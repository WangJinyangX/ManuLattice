package io.manulattice.inventory;

import static io.manulattice.identity.IdentityTypes.Role.*;
import static io.manulattice.operations.BusinessData.*;

import io.manulattice.http.ApiException;
import io.manulattice.identity.FactoryAuthorization;
import io.manulattice.identity.FactoryAuthorization.Scope;
import io.manulattice.inventory.ledger.StockLedger;
import io.manulattice.operations.BusinessCommands;
import io.manulattice.operations.BusinessCommands.Receipt;
import io.manulattice.operations.BusinessData;
import io.manulattice.production.ProductionRuns;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class InventoryService {
    private final JdbcTemplate jdbc;
    private final FactoryAuthorization access;
    private final BusinessData data;
    private final BusinessCommands commands;
    private final StockLedger stock;
    private final ProductionRuns runs;

    InventoryService(JdbcTemplate jdbc, FactoryAuthorization access, BusinessData data, BusinessCommands commands,
                     StockLedger stock, ProductionRuns runs) {
        this.jdbc = jdbc; this.access = access; this.data = data; this.commands = commands; this.stock = stock;
        this.runs = runs;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public List<Map<String,Object>> balances(UUID factory, UUID actor, String state, UUID location, int offset, int size,
                                            String query, UUID work, UUID lot, boolean availableOnly, boolean spareOnly) {
        access.require(factory,actor,false,WAREHOUSE,INVENTORY_APPROVER,PLANNER,QUALITY_INSPECTOR,QUALITY_APPROVER);
        return jdbc.queryForList("""
                SELECT l.id AS "lotId", l.number AS "lotNumber", l.state,l.parent_id AS "parentId", m.code AS "materialCode",
                    s.id AS "locationId", s.code AS "locationCode", b.on_hand::text AS "onHand",b.reserved::text,b.version,
                    (CASE WHEN l.state='RELEASED' THEN b.on_hand-b.reserved ELSE 0 END)::text AS available
                FROM stock_balance b JOIN stock_lot l ON (b.factory_id,b.lot_id)=(l.factory_id,l.id)
                JOIN material m ON (l.factory_id,l.material_id)=(m.factory_id,m.id)
                JOIN stock_location s ON (b.factory_id,b.location_id)=(s.factory_id,s.id)
                WHERE b.factory_id=? AND (?::text IS NULL OR l.state=?) AND (?::uuid IS NULL OR b.location_id=?)
                    AND l.id=coalesce(?,l.id) AND (NOT ? OR l.receipt_line_id IS NOT NULL) AND (NOT ? OR (l.state='RELEASED' AND b.on_hand>b.reserved))
                    AND (?::uuid IS NULL OR EXISTS (SELECT 1 FROM execution_batch e
                         WHERE (e.factory_id,e.id)=(l.factory_id,l.execution_id) AND e.work_order_id=?))
                    AND (strpos(lower(l.number),lower(?))>0 OR strpos(lower(m.code),lower(?))>0
                         OR strpos(lower(m.name),lower(?))>0 OR strpos(lower(s.code),lower(?))>0)
                ORDER BY l.number,s.code,l.id,b.location_id LIMIT ? OFFSET ?
                """,factory,state,state,location,location,lot,spareOnly,availableOnly,work,work,query,query,query,query,size,offset);
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Map<String,Object> lot(UUID factory, UUID actor, UUID id, int offset, int size) {
        access.require(factory,actor,false,WAREHOUSE,INVENTORY_APPROVER,PLANNER,QUALITY_INSPECTOR,QUALITY_APPROVER);
        var result = data.require("""
                SELECT b.id,b.number,b.state,b.parent_id AS "parentId",b.split_id AS "splitId",l.supplier_lot AS "supplierLot",
                    l.receipt_id AS "receiptId",l.quantity::text AS "receivedQuantity",b.execution_id AS "executionId"
                FROM stock_lot b LEFT JOIN goods_receipt_line l ON (b.factory_id,b.receipt_line_id)=(l.factory_id,l.id)
                WHERE b.factory_id=? AND b.id=?
                """,factory,id);
        result.put("children",jdbc.queryForList("""
                SELECT id,number,state FROM stock_lot WHERE factory_id=? AND parent_id=? ORDER BY number,id
                """,factory,id));
        result.put("movements",jdbc.queryForList("""
                SELECT m.id,m.document_id AS "documentId",m.line_id AS "lineId",s.code AS "locationCode",
                    m.kind,m.on_hand_delta::text AS "onHandDelta",m.reserved_delta::text AS "reservedDelta",
                    m.origin_document_id AS "originDocumentId",m.recorded_at AS "recordedAt"
                FROM stock_movement m JOIN stock_location s ON (m.factory_id,m.location_id)=(s.factory_id,s.id)
                WHERE m.factory_id=? AND m.lot_id=? ORDER BY m.recorded_at DESC,m.id DESC LIMIT ? OFFSET ?
                """,factory,id,size,offset));
        result.put("stateEvents",jdbc.queryForList("""
                SELECT previous_state AS "previousState",result_state AS "resultState",document_id AS "documentId",
                    occurred_at AS "occurredAt" FROM lot_state_event WHERE factory_id=? AND lot_id=?
                ORDER BY occurred_at DESC,id DESC LIMIT ? OFFSET ?
                """,factory,id,size,offset));
        return result;
    }

    @Transactional
    public Receipt transfer(UUID factory, UUID actor, UUID key, InventoryController.Transfer input, UUID request) {
        var scope = access.require(factory,actor,true,WAREHOUSE);
        long quantity = quantity(input.quantity(),false);
        if (input.sourceId().equals(input.destinationId())) throw ApiException.invalid("调拨起点与终点必须不同。");
        return commands.once(scope,"transfer-stock",key,List.of(input.lotId(),input.sourceId(),input.destinationId(),quantity),
                () -> move(scope,input.lotId(),input.sourceId(),input.destinationId(),quantity,null,request));
    }

    @Transactional
    public Receipt reverseTransfer(UUID factory, UUID actor, UUID id, UUID key, UUID request) {
        var scope = access.require(factory,actor,true,WAREHOUSE);
        return commands.once(scope,"reverse-transfer",key,id,() -> {
            var origin = data.require("SELECT * FROM stock_transfer WHERE factory_id=? AND id=?",factory,id);
            if (origin.get("origin_id") != null) throw ApiException.conflict("TRANSFER_ALREADY_REVERSED","这是一笔逆向调拨。");
            return move(scope,id(origin,"lot_id"),id(origin,"destination_id"),id(origin,"source_id"),
                    number(origin,"quantity"),id,request);
        });
    }

    private Receipt move(Scope scope, UUID lotId, UUID source, UUID destination, long amount, UUID origin, UUID request) {
        UUID factory = scope.factory();
        var lot = stock.lockLot(factory,lotId);
        stock.requireReleased(lot);
        data.require("SELECT id FROM stock_location WHERE factory_id=? AND id=?",factory,destination);
        if (origin != null && Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS(SELECT 1 FROM stock_transfer WHERE factory_id=? AND origin_id=?)
                """,Boolean.class,factory,origin))) {
            throw ApiException.conflict("TRANSFER_ALREADY_REVERSED","原调拨已有对应的逆向调拨。");
        }
        stock.ensureBalance(factory,lotId,destination);
        for (UUID location : List.of(source,destination).stream().sorted().toList()) stock.balance(factory,lotId,location);
        UUID transfer = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO stock_transfer(factory_id,id,lot_id,source_id,destination_id,quantity,origin_id)
                VALUES (?,?,?,?,?,?,?)
                """,factory,transfer,lotId,source,destination,amount,origin);
        stock.post(factory,lotId,source,transfer,transfer,"TRANSFER_OUT",-amount,0,origin);
        stock.post(factory,lotId,destination,transfer,transfer,"TRANSFER_IN",amount,0,origin);
        return commands.audit(scope,origin == null ? "STOCK_TRANSFERRED" : "STOCK_TRANSFER_REVERSED",transfer,1,request,
                Map.of("lotId",lotId,"quantity",Long.toString(amount)));
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public List<Map<String,Object>> counts(UUID factory, UUID actor, UUID id, int offset,int size) {
        access.require(factory,actor,false,WAREHOUSE,INVENTORY_APPROVER);
        return jdbc.queryForList("""
                SELECT c.id,c.number,c.version,c.state,c.baseline::text,c.observed::text,c.submitted_by AS "submittedBy",
                    c.decision_reason AS "decisionReason",l.number AS "lotNumber",s.code AS "locationCode"
                FROM stock_count c JOIN stock_lot l ON (c.factory_id,c.lot_id)=(l.factory_id,l.id)
                JOIN stock_location s ON (c.factory_id,c.location_id)=(s.factory_id,s.id)
                WHERE c.factory_id=? AND c.id=coalesce(?,c.id) ORDER BY c.number DESC,c.id LIMIT ? OFFSET ?
                """,factory,id,size,offset);
    }

    @Transactional
    public Receipt count(UUID factory, UUID actor, UUID key, InventoryController.Count input, UUID request) {
        var scope = access.require(factory,actor,true,WAREHOUSE);
        long observed = quantity(input.observed(),true);
        return commands.once(scope,"submit-stock-count",key,List.of(input.lotId(),input.locationId(),input.version(),observed),() -> {
            var lot = stock.lockLot(factory,input.lotId());
            stock.requireReleased(lot);
            var balance = stock.balance(factory,lot.id(),input.locationId());
            if (balance.version() != input.version()) {
                throw ApiException.conflict("COUNT_BASELINE_CHANGED","库存已变化，请重新盘点。");
            }
            UUID count = UUID.randomUUID();
            jdbc.update("""
                    INSERT INTO stock_count(factory_id,id,lot_id,location_id,balance_version,observed,baseline,submitted_by,state)
                    VALUES (?,?,?,?,?,?,?,?,'PENDING')
                    """,factory,count,lot.id(),input.locationId(),balance.version(),observed,balance.onHand(),actor);
            return commands.audit(scope,"STOCK_COUNT_SUBMITTED",count,1,request,Map.of("lotId",lot.id(),"observed",input.observed()));
        });
    }

    @Transactional
    public Receipt decideCount(UUID factory, UUID actor, UUID id, UUID key, InventoryController.Decision input,
                               boolean approve,UUID request) {
        var scope = access.require(factory,actor,true,INVENTORY_APPROVER);
        if (!approve && (input.reason() == null || input.reason().isBlank())) throw ApiException.invalid("请输入退回原因。");
        String reason = approve ? "" : input.reason().trim();
        return commands.once(scope,approve ? "approve-stock-count" : "return-stock-count",key,List.of(id,input.version(),reason),() -> {
            var source = data.require("""
                    SELECT c.lot_id,l.execution_id FROM stock_count c JOIN stock_lot l ON (c.factory_id,c.lot_id)=(l.factory_id,l.id)
                    WHERE c.factory_id=? AND c.id=?
                    """,factory,id);
            UUID lotId = id(source,"lot_id");
            UUID execution = id(source,"execution_id");
            // Match shipment and disposition lock order before changing finished stock.
            UUID work = approve && execution != null ? runs.lockOutputWork(factory,execution) : null;
            var lot = stock.lockLot(factory,lotId);
            var count = data.require("SELECT * FROM stock_count WHERE factory_id=? AND id=? FOR UPDATE",factory,id);
            version(count,input.version());
            state(count,"PENDING");
            otherActor(actor,count.get("submitted_by"));
            String next = "RETURNED";
            String outcome = reason;
            if (approve) {
                stock.requireReleased(lot);
                UUID location = id(count,"location_id");
                var balance = stock.balance(factory,lotId,location);
                if (balance.version() != number(count,"balance_version")) {
                    throw ApiException.conflict("COUNT_BASELINE_CHANGED","盘点期间库存有变化，请退回并重新盘点。");
                }
                long observed = number(count,"observed");
                if (observed < balance.reserved()) throw ApiException.conflict("INSUFFICIENT_STOCK","实盘量低于已预留量。");
                next = "APPROVED";
                if (observed < balance.onHand()) {
                    long loss = balance.onHand()-observed;
                    stock.post(factory,lotId,location,id,id,"COUNT_LOSS",-loss,0,null);
                    if (work != null) runs.releaseOutput(factory,work,execution,loss);
                } else if (observed > balance.onHand()) {
                    next = "SURPLUS";
                    outcome = "已保留盘盈差异，请核对收货等源单。";
                }
            }
            jdbc.update("UPDATE stock_count SET state=?,version=version+1,decided_by=?,decision_reason=? WHERE factory_id=? AND id=?",
                    next,actor,outcome.isEmpty() ? null : outcome,factory,id);
            return commands.audit(scope,"STOCK_COUNT_"+next,id,input.version()+1,request,Map.of("state",next,"reason",outcome));
        });
    }
}
