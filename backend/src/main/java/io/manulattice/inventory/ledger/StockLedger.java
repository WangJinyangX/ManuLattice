package io.manulattice.inventory.ledger;

import static io.manulattice.operations.BusinessData.*;

import io.manulattice.http.ApiException;
import io.manulattice.operations.BusinessData;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(propagation = Propagation.MANDATORY)
public class StockLedger {
    private final JdbcTemplate jdbc;
    private final BusinessData data;

    public StockLedger(JdbcTemplate jdbc, BusinessData data) {
        this.jdbc = jdbc; this.data = data;
    }

    public Lot lockLot(UUID factory, UUID lot) {
        var row = data.require("""
                SELECT material_id, receipt_line_id, state FROM stock_lot WHERE factory_id=? AND id=? FOR UPDATE
                """, factory, lot);
        return new Lot(lot, id(row, "material_id"), id(row, "receipt_line_id"), (String) row.get("state"));
    }

    public Balance balance(UUID factory, UUID lot, UUID location) {
        var row = data.require("""
                SELECT on_hand, reserved, version FROM stock_balance
                WHERE (factory_id,lot_id,location_id)=(?,?,?) FOR UPDATE
                """, factory, lot, location);
        return new Balance(number(row, "on_hand"), number(row, "reserved"), number(row, "version"));
    }

    public void ensureBalance(UUID factory, UUID lot, UUID location) {
        jdbc.update("""
                INSERT INTO stock_balance(factory_id,lot_id,location_id,on_hand) VALUES (?,?,?,0)
                ON CONFLICT DO NOTHING
                """, factory, lot, location);
    }

    public UUID receive(UUID factory, UUID material, UUID line, UUID receipt, UUID location, long quantity) {
        UUID lot = createLot(factory, material, line, null, null, "PENDING_INSPECTION");
        ensureBalance(factory, lot, location);
        post(factory, lot, location, receipt, line, "RECEIPT", quantity, 0, null);
        return lot;
    }

    public UUID produce(UUID factory, UUID material, UUID execution, UUID location, long quantity) {
        UUID lot = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO stock_lot(factory_id,id,material_id,execution_id,state)
                VALUES (?,?,?,?,'PENDING_INSPECTION')
                """,factory,lot,material,execution);
        ensureBalance(factory,lot,location);
        post(factory,lot,location,execution,lot,"PRODUCTION_OUTPUT",quantity,0,null);
        return lot;
    }

    public void decide(UUID factory, Lot lot, UUID location, UUID inspection, long released, long isolated) {
        if (released == 0 || isolated == 0) {
            changeState(factory, lot, released > 0 ? "RELEASED" : "ISOLATED", inspection);
            return;
        }
        UUID split = UUID.randomUUID();
        var good = createLot(factory, lot.material(), lot.receiptLine(), lot.id(), split, "RELEASED");
        var held = createLot(factory, lot.material(), lot.receiptLine(), lot.id(), split, "ISOLATED");
        ensureBalance(factory, good, location);
        ensureBalance(factory, held, location);
        post(factory, lot.id(), location, inspection, split, "SPLIT_OUT", -add(released, isolated), 0, null);
        post(factory, good, location, inspection, split, "SPLIT_IN", released, 0, null);
        post(factory, held, location, inspection, split, "SPLIT_IN", isolated, 0, null);
        changeState(factory, lot, "SPLIT", inspection);
    }

    public void changeState(UUID factory, Lot lot, String state, UUID document) {
        jdbc.update("UPDATE stock_lot SET state=?, version=version+1 WHERE factory_id=? AND id=?",
                state, factory, lot.id());
        jdbc.update("""
                INSERT INTO lot_state_event(factory_id,id,lot_id,previous_state,result_state,document_id)
                VALUES (?,?,?,?,?,?)
                """, factory, UUID.randomUUID(), lot.id(), lot.state(), state, document);
    }

    public void post(UUID factory, UUID lot, UUID location, UUID document, UUID line, String kind,
                     long onHandDelta, long reservedDelta, UUID origin) {
        var current = balance(factory, lot, location);
        long onHand = add(current.onHand(), onHandDelta);
        long reserved = add(current.reserved(), reservedDelta);
        if (reserved < 0 || onHand < reserved) throw ApiException.conflict("INSUFFICIENT_STOCK", "库存可操作数量不足。");
        jdbc.update("""
                UPDATE stock_balance SET on_hand=?, reserved=?, version=version+1
                WHERE (factory_id,lot_id,location_id)=(?,?,?)
                """, onHand, reserved, factory, lot, location);
        jdbc.update("""
                INSERT INTO stock_movement(factory_id,id,lot_id,location_id,document_id,line_id,kind,on_hand_delta,
                    reserved_delta,origin_document_id) VALUES (?,?,?,?,?,?,?,?,?,?)
                """, factory, UUID.randomUUID(), lot, location, document, line, kind, onHandDelta, reservedDelta, origin);
    }

    public void requireReleased(Lot lot) {
        if (!"RELEASED".equals(lot.state())) throw ApiException.conflict("LOT_NOT_RELEASED", "该批次尚不可操作。");
    }

    private UUID createLot(UUID factory, UUID material, UUID line, UUID parent, UUID split, String state) {
        UUID lot = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO stock_lot(factory_id,id,material_id,receipt_line_id,parent_id,split_id,state)
                VALUES (?,?,?,?,?,?,?)
                """, factory, lot, material, line, parent, split, state);
        return lot;
    }

    public record Lot(UUID id, UUID material, UUID receiptLine, String state) {}
    public record Balance(long onHand, long reserved, long version) {}
}
