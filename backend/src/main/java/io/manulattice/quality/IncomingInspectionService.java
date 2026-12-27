package io.manulattice.quality;

import static io.manulattice.identity.IdentityTypes.Role.*;
import static io.manulattice.operations.BusinessData.*;

import io.manulattice.http.ApiException;
import io.manulattice.identity.FactoryAuthorization;
import io.manulattice.inventory.ledger.StockLedger;
import io.manulattice.operations.BusinessCommands;
import io.manulattice.operations.BusinessCommands.Receipt;
import io.manulattice.operations.BusinessData;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
class IncomingInspectionService {
    private static final String VIEW = """
            SELECT i.id,i.number,i.version,i.state,i.lot_id AS "lotId",b.number AS "lotNumber",m.code AS "materialCode",
                   i.quantity::text,i.released::text,i.isolated::text,i.evidence,i.submitted_by AS "submittedBy",
                   i.decision_reason AS "decisionReason",s.revision AS "specRevision",s.criteria,l.supplier_lot AS "supplierLot"
            FROM incoming_inspection i JOIN stock_lot b ON (i.factory_id,i.lot_id)=(b.factory_id,b.id)
            JOIN material m ON (i.factory_id,i.material_id)=(m.factory_id,m.id)
            JOIN inspection_spec s ON (i.factory_id,i.spec_id)=(s.factory_id,s.id)
            JOIN goods_receipt_line l ON (i.factory_id,i.receipt_line_id)=(l.factory_id,l.id)
            WHERE i.factory_id=? AND (? OR i.state <> 'DRAFT')
            """;
    private final JdbcTemplate jdbc;
    private final FactoryAuthorization access;
    private final BusinessData data;
    private final BusinessCommands commands;
    private final StockLedger stock;

    IncomingInspectionService(JdbcTemplate jdbc, FactoryAuthorization access, BusinessData data,
                               BusinessCommands commands, StockLedger stock) {
        this.jdbc = jdbc; this.access = access; this.data = data; this.commands = commands; this.stock = stock;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public List<Map<String,Object>> list(UUID factory, UUID actor, boolean pendingOnly, int offset, int size) {
        var scope = access.require(factory, actor, false, QUALITY_INSPECTOR, QUALITY_APPROVER);
        return jdbc.queryForList(VIEW + " AND (NOT ? OR i.state='PENDING') ORDER BY i.number DESC,i.id LIMIT ? OFFSET ?", factory,
                scope.roles().contains(QUALITY_INSPECTOR), pendingOnly, size, offset);
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Map<String,Object> detail(UUID factory, UUID actor, UUID inspection) {
        var scope = access.require(factory, actor, false, QUALITY_INSPECTOR, QUALITY_APPROVER);
        return data.require(VIEW + " AND i.id=?", factory, scope.roles().contains(QUALITY_INSPECTOR), inspection);
    }

    @Transactional
    public Receipt enter(UUID factory, UUID actor, UUID id, UUID key, IncomingInspectionController.Result input,
                         boolean submit, UUID request) {
        var scope = access.require(factory, actor, true, QUALITY_INSPECTOR);
        long released = quantity(input.released(), true);
        long isolated = quantity(input.isolated(), true);
        String evidence = input.evidence().trim();
        return commands.once(scope, submit ? "submit-iqc" : "save-iqc", key,
                List.of(id,input.version(),released,isolated,evidence), () -> {
            var lot = lockLot(factory,id);
            var report = lockReport(factory,id);
            version(report, input.version());
            state(report, "DRAFT");
            requirePendingLot(lot);
            if (add(released,isolated) != number(report,"quantity")) {
                throw ApiException.invalid("合格与隔离数量之和必须等于待检数量。");
            }
            jdbc.update("""
                    UPDATE incoming_inspection SET released=?,isolated=?,evidence=?,state=?,version=version+1,
                        submitted_by=?,decided_by=NULL,decision_reason=NULL WHERE factory_id=? AND id=?
                    """, released,isolated,evidence,submit ? "PENDING" : "DRAFT",submit ? actor : null,factory,id);
            return commands.audit(scope, submit ? "IQC_SUBMITTED" : "IQC_SAVED", id,input.version()+1,request,
                    Map.of("released",input.released(),"isolated",input.isolated()));
        });
    }

    @Transactional
    public Receipt decide(UUID factory, UUID actor, UUID id, UUID key, IncomingInspectionController.Decision input,
                           boolean approve, UUID request) {
        var scope = access.require(factory, actor, true, QUALITY_APPROVER);
        if (!approve && (input.reason() == null || input.reason().isBlank())) throw ApiException.invalid("请输入退回原因。");
        String reason = approve ? "" : input.reason().trim();
        return commands.once(scope, approve ? "approve-iqc" : "return-iqc", key,List.of(id,input.version(),reason), () -> {
            var lot = lockLot(factory,id);
            var report = lockReport(factory,id);
            version(report,input.version());
            state(report,"PENDING");
            requirePendingLot(lot);
            otherActor(actor,report.get("submitted_by"));
            if (approve) {
                UUID location = id(data.require("SELECT location_id FROM goods_receipt_line WHERE factory_id=? AND id=?",
                        factory,lot.receiptLine()),"location_id");
                var balance = stock.balance(factory,lot.id(),location);
                if (balance.onHand() != number(report,"quantity") || balance.reserved() != 0) {
                    throw ApiException.conflict("INSPECTION_BALANCE_CHANGED","待检数量或预留已变化。");
                }
                stock.decide(factory,lot,location,id,number(report,"released"),number(report,"isolated"));
            }
            jdbc.update("""
                    UPDATE incoming_inspection SET state=?,version=version+1,decided_by=?,decision_reason=?,
                        approved_at=CASE WHEN ? THEN statement_timestamp() ELSE NULL END WHERE factory_id=? AND id=?
                    """, approve ? "APPROVED" : "DRAFT",actor,approve ? null : reason,approve,factory,id);
            return commands.audit(scope, approve ? "IQC_APPROVED" : "IQC_RETURNED",id,input.version()+1,request,
                    Map.of("lotId",lot.id(),"reason",reason));
        });
    }

    private StockLedger.Lot lockLot(UUID factory, UUID inspection) {
        UUID lotId = id(data.require("SELECT lot_id FROM incoming_inspection WHERE factory_id=? AND id=?", factory,inspection),"lot_id");
        return stock.lockLot(factory,lotId);
    }

    private Map<String,Object> lockReport(UUID factory, UUID id) {
        return data.require("SELECT * FROM incoming_inspection WHERE factory_id=? AND id=? FOR UPDATE", factory,id);
    }

    private static void requirePendingLot(StockLedger.Lot lot) {
        if (!lot.state().equals("PENDING_INSPECTION")) throw ApiException.conflict("LOT_NOT_PENDING","该批次已离开待检状态。");
    }
}
