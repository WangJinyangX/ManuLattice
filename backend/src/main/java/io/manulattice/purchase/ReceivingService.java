package io.manulattice.purchase;

import static io.manulattice.identity.IdentityTypes.Role.WAREHOUSE;
import static io.manulattice.operations.BusinessData.*;

import io.manulattice.http.ApiException;
import io.manulattice.identity.FactoryAuthorization;
import io.manulattice.inventory.ledger.StockLedger;
import io.manulattice.operations.BusinessCommands;
import io.manulattice.operations.BusinessCommands.Receipt;
import io.manulattice.operations.BusinessData;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
class ReceivingService {
    private final JdbcTemplate jdbc;
    private final BusinessData data;
    private final FactoryAuthorization access;
    private final BusinessCommands commands;
    private final PurchaseService purchase;
    private final StockLedger stock;

    ReceivingService(JdbcTemplate jdbc, BusinessData data, FactoryAuthorization access, BusinessCommands commands,
                     PurchaseService purchase, StockLedger stock) {
        this.jdbc = jdbc; this.data = data; this.access = access; this.commands = commands;
        this.purchase = purchase; this.stock = stock;
    }

    @Transactional
    public Receipt receive(UUID factory, UUID actor, UUID order, UUID key, PurchaseController.Delivery input, UUID request) {
        var scope = access.require(factory, actor, true, WAREHOUSE);
        var lines = input.lines().stream().map(line -> new Delivered(line.orderLineId(), line.locationId(),
                line.supplierLot().trim(), quantity(line.quantity(), false))).toList();
        return commands.once(scope, "receive-purchase-order", key, List.of(order, input.version(), lines), () -> {
            var header = purchase.lockOrder(factory, order);
            version(header, input.version());
            PurchaseService.requireOpen(header);
            var totals = new TreeMap<UUID, Long>();
            lines.forEach(line -> totals.merge(line.orderLine(), line.quantity(), (left, right) -> add(left, right)));
            var approved = new HashMap<UUID, Map<String,Object>>();
            totals.forEach((line, received) -> {
                var row = lockLine(factory, order, line);
                if (received > number(row, "quantity") - number(row, "received")) {
                    throw ApiException.conflict("ORDER_QUANTITY_EXCEEDED", "累计到货超过采购行剩余数量。");
                }
                approved.put(line, row);
            });

            UUID receipt = UUID.randomUUID();
            jdbc.update("INSERT INTO goods_receipt(factory_id,id,order_id) VALUES (?,?,?)", factory, receipt, order);
            for (var line : lines) {
                var approvedLine = approved.get(line.orderLine());
                var material = id(approvedLine, "material_id");
                var criteria = jdbc.queryForList("""
                        SELECT id FROM inspection_spec WHERE factory_id=? AND material_id=? AND state='PUBLISHED' FOR SHARE
                        """, UUID.class, factory, material).stream().findFirst().orElseThrow(() ->
                        ApiException.conflict("IQC_SPEC_REQUIRED", "物料需要已发布的来料检验规格。"));
                data.require("SELECT id FROM stock_location WHERE factory_id=? AND id=?", factory, line.location());
                var receiptLine = UUID.randomUUID();
                jdbc.update("""
                        INSERT INTO goods_receipt_line(factory_id,id,receipt_id,order_id,order_line_id,material_id,
                            location_id,supplier_lot,quantity,unit_price,currency) VALUES (?,?,?,?,?,?,?,?,?,?,?)
                        """, factory, receiptLine, receipt, order, line.orderLine(), material, line.location(),
                        line.supplierLot(), line.quantity(), approvedLine.get("unit_price"), header.get("currency"));
                UUID lot = stock.receive(factory, material, receiptLine, receipt, line.location(), line.quantity());
                jdbc.update("""
                        INSERT INTO incoming_inspection(factory_id,id,lot_id,material_id,receipt_line_id,spec_id,quantity)
                        VALUES (?,?,?,?,?,?,?)
                        """, factory, UUID.randomUUID(), lot, material, receiptLine, criteria, line.quantity());
            }
            totals.forEach((line, amount) -> updateLine(factory, line, amount));
            syncOrder(factory, order);
            return commands.audit(scope, "GOODS_RECEIVED", receipt, 1, request, Map.of("orderId", order, "lines", lines.size()));
        });
    }

    @Transactional
    public Receipt reverse(UUID factory, UUID actor, UUID receipt, UUID key, PurchaseController.Decision command, UUID request) {
        var scope = access.require(factory, actor, true, WAREHOUSE);
        String reason = PurchaseService.requireReason(command.reason());
        return commands.once(scope, "reverse-purchase-receipt", key, List.of(receipt, command.version(), reason), () -> {
            var order = id(data.require("SELECT order_id FROM goods_receipt WHERE factory_id=? AND id=?", factory, receipt), "order_id");
            purchase.lockOrder(factory, order);
            var original = data.require("SELECT version,reversal_reason FROM goods_receipt WHERE factory_id=? AND id=? FOR UPDATE",
                    factory, receipt);
            version(original, command.version());
            if (original.get("reversal_reason") != null) throw ApiException.conflict("RECEIPT_REVERSED", "该收货已冲销。");
            var lines = jdbc.queryForList("""
                    SELECT l.id,l.order_line_id,l.location_id,l.quantity,b.id AS lot_id,i.id AS inspection_id
                    FROM goods_receipt_line l JOIN stock_lot b
                      ON (l.factory_id,l.id)=(b.factory_id,b.receipt_line_id) AND b.parent_id IS NULL
                    JOIN incoming_inspection i ON (b.factory_id,b.id)=(i.factory_id,i.lot_id)
                    WHERE l.factory_id=? AND l.receipt_id=?
                    """, factory, receipt);
            var totals = new TreeMap<UUID,Long>();
            lines.forEach(line -> totals.merge(id(line, "order_line_id"), number(line, "quantity"), (left, right) -> add(left,right)));
            totals.keySet().forEach(line -> lockLine(factory, order, line));
            var lots = new TreeMap<UUID, StockLedger.Lot>();
            lines.stream().map(line -> id(line, "lot_id")).sorted().forEach(id -> lots.put(id, stock.lockLot(factory,id)));
            lines.stream().map(line -> id(line, "inspection_id")).sorted().forEach(id -> state(data.require("""
                    SELECT state FROM incoming_inspection WHERE factory_id=? AND id=? FOR UPDATE
                    """, factory,id), "DRAFT"));
            UUID reversal = UUID.randomUUID();
            for (var line : lines) {
                var lot = lots.get(id(line, "lot_id"));
                var location = id(line, "location_id");
                var balance = stock.balance(factory, lot.id(), location);
                if (!lot.state().equals("PENDING_INSPECTION") || balance.onHand() != number(line,"quantity")
                        || balance.reserved() != 0) {
                    throw ApiException.conflict("RECEIPT_HAS_DOWNSTREAM", "收货批次已有后续库存业务。");
                }
                stock.post(factory, lot.id(), location, reversal, id(line,"id"), "RECEIPT_REVERSAL",
                        -balance.onHand(), 0, receipt);
                stock.changeState(factory, lot, "REVERSED", reversal);
                jdbc.update("UPDATE incoming_inspection SET state='CANCELLED',version=version+1 WHERE factory_id=? AND id=?",
                        factory,id(line,"inspection_id"));
            }
            totals.forEach((line, amount) -> updateLine(factory, line, -amount));
            syncOrder(factory, order);
            jdbc.update("UPDATE goods_receipt SET reversal_reason=?, version=version+1 WHERE factory_id=? AND id=?", reason,factory,receipt);
            return commands.audit(scope, "GOODS_RECEIPT_REVERSED", receipt, command.version()+1, request,
                    Map.of("reversalId", reversal, "reason", reason));
        });
    }

    private Map<String,Object> lockLine(UUID factory, UUID order, UUID line) {
        return data.require("""
                SELECT material_id,quantity,received,unit_price FROM purchase_order_line
                WHERE factory_id=? AND order_id=? AND id=? FOR UPDATE
                """, factory, order, line);
    }

    private void updateLine(UUID factory, UUID id, long difference) {
        jdbc.update("UPDATE purchase_order_line SET received=received+? WHERE factory_id=? AND id=?", difference, factory, id);
    }

    private void syncOrder(UUID factory, UUID order) {
        jdbc.update("""
                UPDATE purchase_order SET version=version+1, state=CASE
                    WHEN state='CLOSED' THEN state
                    WHEN NOT EXISTS (SELECT 1 FROM purchase_order_line WHERE factory_id=? AND order_id=? AND received<quantity)
                        THEN 'RECEIVED'
                    WHEN EXISTS (SELECT 1 FROM purchase_order_line WHERE factory_id=? AND order_id=? AND received>0)
                        THEN 'PARTIAL'
                    ELSE 'SENT' END
                WHERE factory_id=? AND id=?
                """, factory, order, factory, order, factory, order);
    }

    private record Delivered(UUID orderLine, UUID location, String supplierLot, long quantity) {}
}
