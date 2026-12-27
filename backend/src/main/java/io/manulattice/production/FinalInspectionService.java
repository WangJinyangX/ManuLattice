package io.manulattice.production;

import static io.manulattice.identity.IdentityTypes.Role.*;
import static io.manulattice.operations.BusinessData.*;

import io.manulattice.http.ApiException;
import io.manulattice.identity.FactoryAuthorization;
import io.manulattice.inventory.ledger.StockLedger;
import io.manulattice.operations.BusinessCommands;
import io.manulattice.operations.BusinessCommands.Receipt;
import io.manulattice.operations.BusinessData;
import jakarta.validation.constraints.*;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
class FinalInspectionService {
    private static final String INSPECTIONS = """
            SELECT i.id,i.number,i.state,i.version,i.lot_id AS "lotId",l.number AS "lotNumber",i.quantity::text,i.passed,
                i.evidence,i.submitted_by AS "submittedBy",i.decision_reason AS "decisionReason",
                i.scrap_requested_by AS "scrapRequestedBy",i.scrap_reason AS "scrapReason",s.criteria,s.revision AS "specRevision",
                e.number AS "executionNumber",l.execution_id AS "executionId"
            FROM final_inspection i JOIN stock_lot l ON (i.factory_id,i.lot_id)=(l.factory_id,l.id)
            JOIN final_spec s ON (i.factory_id,i.spec_id)=(s.factory_id,s.id)
            JOIN execution_batch e ON (l.factory_id,l.execution_id)=(e.factory_id,e.id)
            WHERE i.factory_id=? AND (? OR i.state<>'DRAFT')
            """;

    private final JdbcTemplate jdbc;
    private final FactoryAuthorization access;
    private final BusinessData data;
    private final BusinessCommands commands;
    private final ProductionRuns runs;
    private final StockLedger stock;

    FinalInspectionService(JdbcTemplate jdbc,FactoryAuthorization access,BusinessData data,BusinessCommands commands,
                           ProductionRuns runs,StockLedger stock) {
        this.jdbc=jdbc;this.access=access;this.data=data;this.commands=commands;this.runs=runs;this.stock=stock;
    }

    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public List<Map<String,Object>> list(UUID factory,UUID actor,boolean pendingOnly,int offset,int size) {
        var scope=access.require(factory,actor,false,QUALITY_INSPECTOR,QUALITY_APPROVER);
        return jdbc.queryForList(INSPECTIONS + """
                AND (NOT ? OR i.state IN ('PENDING','SCRAP_PENDING'))
                ORDER BY i.number DESC,i.id LIMIT ? OFFSET ?
                """,factory,scope.roles().contains(QUALITY_INSPECTOR),pendingOnly,size,offset);
    }

    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Map<String,Object> get(UUID factory,UUID actor,UUID id) {
        var scope=access.require(factory,actor,false,QUALITY_INSPECTOR,QUALITY_APPROVER);
        return data.require(INSPECTIONS + "AND i.id=?",factory,scope.roles().contains(QUALITY_INSPECTOR),id);
    }

    @Transactional
    public Receipt submit(UUID factory,UUID actor,UUID id,UUID key,Inspection input,UUID request) {
        var scope=access.require(factory,actor,true,QUALITY_INSPECTOR);
        return commands.once(scope,"submit-final-inspection",key,List.of(id,input.version(),input.passed(),input.evidence().trim()),()->{
            var locked=lockInspection(factory,id);
            version(locked.report(),input.version()); state(locked.report(),"DRAFT"); requireState(locked.lot(),"PENDING_INSPECTION");
            jdbc.update("""
                    UPDATE final_inspection SET state='PENDING',version=version+1,passed=?,evidence=?,submitted_by=?,decided_by=NULL,
                        decision_reason=NULL WHERE factory_id=? AND id=?
                    """,input.passed(),input.evidence().trim(),actor,factory,id);
            return commands.audit(scope,"FQC_SUBMITTED",id,input.version()+1,request,Map.of("passed",input.passed()));
        });
    }

    @Transactional
    public Receipt decide(UUID factory,UUID actor,UUID id,UUID key,long expected,boolean approve,String reason,UUID request) {
        var scope=access.require(factory,actor,true,QUALITY_APPROVER);
        String comment=approve?"":requiredReason(reason);
        return commands.once(scope,approve?"approve-final-inspection":"return-final-inspection",key,List.of(id,expected,comment),()->{
            var locked=lockInspection(factory,id); var report=locked.report();
            version(report,expected); state(report,"PENDING"); requireState(locked.lot(),"PENDING_INSPECTION");
            otherActor(actor,report.get("submitted_by"));
            if(approve) {
                requireFullBalance(factory,locked);
                stock.changeState(factory,locked.lot(),Boolean.TRUE.equals(report.get("passed"))?"RELEASED":"ISOLATED",id);
            }
            jdbc.update("UPDATE final_inspection SET state=?,version=version+1,decided_by=?,decision_reason=? WHERE factory_id=? AND id=?",
                    approve?"APPROVED":"DRAFT",actor,comment.isEmpty()?null:comment,factory,id);
            return commands.audit(scope,approve?"FQC_APPROVED":"FQC_RETURNED",id,expected+1,request,Map.of("reason",comment));
        });
    }

    @Transactional
    public Receipt scrap(UUID factory,UUID actor,UUID id,UUID key,long expected,boolean approve,String reason,UUID request) {
        var scope=access.require(factory,actor,true,approve?QUALITY_APPROVER:QUALITY_INSPECTOR);
        String comment=approve?"":requiredReason(reason);
        return commands.once(scope,approve?"approve-finished-scrap":"request-finished-scrap",key,List.of(id,expected,comment),()->{
            var locked=lockInspection(factory,id); var report=locked.report();
            version(report,expected); state(report,approve?"SCRAP_PENDING":"APPROVED"); requireState(locked.lot(),"ISOLATED");
            if(Boolean.TRUE.equals(jdbc.queryForObject("""
                    SELECT EXISTS(SELECT 1 FROM lot_disposition WHERE factory_id=? AND lot_id=? AND state='PENDING')
                    """,Boolean.class,factory,locked.lot().id()))) {
                throw ApiException.conflict("DISPOSITION_PENDING","该批已被另一项质量处置占用。");
            }
            requireFullBalance(factory,locked);
            if(approve) {
                otherActor(actor,report.get("scrap_requested_by"));
                long amount=number(report,"quantity");
                stock.post(factory,locked.lot().id(),id(report,"location_id"),id,id,"FINISHED_SCRAP",-amount,0,null);
                stock.changeState(factory,locked.lot(),"SCRAPPED",id);
                runs.releaseOutput(factory,locked.run().workId(),locked.execution(),amount);
            }
            jdbc.update("""
                    UPDATE final_inspection SET state=?,version=version+1,
                       scrap_requested_by=coalesce(?,scrap_requested_by),scrap_reason=coalesce(?,scrap_reason)
                    WHERE factory_id=? AND id=?
                    """,approve?"SCRAPPED":"SCRAP_PENDING",approve?null:actor,approve?null:comment,factory,id);
            return commands.audit(scope,approve?"FINISHED_SCRAP_APPROVED":"FINISHED_SCRAP_REQUESTED",id,expected+1,request,Map.of("reason",comment));
        });
    }

    private Locked lockInspection(UUID factory,UUID id) {
        var pointer=data.require("""
                SELECT i.lot_id,l.execution_id FROM final_inspection i JOIN stock_lot l ON (i.factory_id,i.lot_id)=(l.factory_id,l.id)
                WHERE i.factory_id=? AND i.id=?
                """,factory,id);
        UUID execution=id(pointer,"execution_id");
        var run=runs.lockRun(factory,execution);
        var lot=stock.lockLot(factory,id(pointer,"lot_id"));
        var report=data.require("SELECT * FROM final_inspection WHERE factory_id=? AND id=? FOR UPDATE",factory,id);
        return new Locked(execution,run,lot,report);
    }

    private void requireFullBalance(UUID factory,Locked locked) {
        var balance=stock.balance(factory,locked.lot().id(),id(locked.report(),"location_id"));
        if(balance.onHand()!=number(locked.report(),"quantity")||balance.reserved()!=0) {
            throw ApiException.conflict("INSPECTION_BALANCE_CHANGED","成品在库数量或占用已变化。");
        }
    }

    private static void requireState(StockLedger.Lot lot,String expected) {
        if(!expected.equals(lot.state())) throw ApiException.conflict("LOT_STATE_CONFLICT","当前批次状态不允许此操作。");
    }

    private static String requiredReason(String reason) {
        if(reason==null||reason.isBlank()) throw ApiException.invalid("请输入原因。");
        return reason.trim();
    }

    record Inspection(@Min(1) long version,@NotNull Boolean passed,@NotBlank @Size(max=2000) String evidence) {}
    private record Locked(UUID execution,ProductionRuns.LockedRun run,StockLedger.Lot lot,Map<String,Object> report) {}
}
