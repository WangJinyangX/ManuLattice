package io.manulattice.production;

import static io.manulattice.identity.IdentityTypes.Role.*;
import static io.manulattice.operations.BusinessData.*;

import io.manulattice.http.ApiError;
import io.manulattice.http.ApiException;
import io.manulattice.identity.FactoryAuthorization;
import io.manulattice.inventory.ledger.StockLedger;
import io.manulattice.operations.BusinessCommands;
import io.manulattice.operations.BusinessData;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/factories/{factory}/lot-quality")
public class LotDispositionController {
    private static final String LOT_VIEW = """
            SELECT l.id,l.number,l.state,l.version,l.execution_id AS "executionId",l.receipt_line_id AS "receiptLineId",
                p.supplier_id AS "supplierId",m.code AS "materialCode",m.unit,
                (SELECT coalesce(sum(b.on_hand),0)::text FROM stock_balance b WHERE (b.factory_id,b.lot_id)=(l.factory_id,l.id)) AS quantity
            FROM stock_lot l JOIN material m ON (l.factory_id,l.material_id)=(m.factory_id,m.id)
            LEFT JOIN goods_receipt_line r ON (l.factory_id,l.receipt_line_id)=(r.factory_id,r.id)
            LEFT JOIN purchase_order p ON (r.factory_id,r.order_id)=(p.factory_id,p.id)
            WHERE l.factory_id=?
            """;
    private final JdbcTemplate jdbc;
    private final BusinessData data;
    private final FactoryAuthorization access;
    private final BusinessCommands commands;
    private final StockLedger stock;
    private final ProductionRuns runs;

    LotDispositionController(JdbcTemplate jdbc,BusinessData data,FactoryAuthorization access,BusinessCommands commands,
                             StockLedger stock,ProductionRuns runs) {
        this.jdbc=jdbc;this.data=data;this.access=access;this.commands=commands;this.stock=stock;this.runs=runs;
    }

    @GetMapping
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Object lots(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,
                       @RequestParam(defaultValue="false") boolean released,@RequestParam(defaultValue="0") @Min(0) int offset) {
        access.require(factory,UUID.fromString(actor),false,QUALITY_INSPECTOR,QUALITY_APPROVER);
        return jdbc.queryForList(LOT_VIEW+"""
                AND (l.state IN ('ISOLATED','REWORK_HELD') OR (? AND l.state='RELEASED'))
                ORDER BY l.number DESC LIMIT 100 OFFSET ?
                """,factory,released,offset);
    }

    @GetMapping("/{lot}")
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Object detail(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID lot) {
        access.require(factory,UUID.fromString(actor),false,QUALITY_INSPECTOR,QUALITY_APPROVER,INVESTIGATOR);
        return Map.of(
                "lot",data.require(LOT_VIEW+"AND l.id=?",factory,lot),
                "dispositions",jdbc.queryForList("""
                    SELECT id,kind,state,version,reason,passed,quantity::text,decision_reason AS "decisionReason",prior_id AS "priorId",
                      original_iqc_id AS "incomingInspectionId",original_fqc_id AS "finalInspectionId",
                      new_execution_id AS "newExecutionId"
                    FROM lot_disposition WHERE factory_id=? AND lot_id=? ORDER BY version,id
                    """,factory,lot),
                "issues",jdbc.queryForList("""
                    SELECT i.id,i.execution_id AS "executionId",e.number AS "executionNumber",e.state,i.consumed::text,
                        (i.issued-i.consumed-i.returned)::text AS "lineRemaining"
                    FROM material_issue i JOIN execution_batch e ON (i.factory_id,i.execution_id)=(e.factory_id,e.id)
                    WHERE i.factory_id=? AND i.lot_id=? AND i.issued>i.returned ORDER BY e.number,i.id
                    """,factory,lot),
                "shipments",jdbc.queryForList("""
                    SELECT s.id,s.number,s.order_line_id AS "orderLineId",l.quantity::text
                    FROM shipment_line l JOIN shipment s ON (l.factory_id,l.shipment_id)=(s.factory_id,s.id)
                    WHERE l.factory_id=? AND l.lot_id=? ORDER BY s.number
                    """,factory,lot));
    }

    @PostMapping("/{lot}/isolate")
    @Transactional
    public Object isolate(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID lot,
                          @RequestHeader("Idempotency-Key") UUID key,@Valid @RequestBody Decision input,HttpServletRequest request) {
        var scope=access.require(factory,UUID.fromString(actor),true,QUALITY_INSPECTOR,QUALITY_APPROVER);
        String reason=reason(input.reason());
        return commands.once(scope,"re-isolate-lot",key,List.of(lot,input.version(),reason),()->{
            var locked=lockLot(factory,lot);
            stock.requireReleased(locked.lot());
            version(data.require("SELECT version FROM stock_lot WHERE factory_id=? AND id=?",factory,lot),input.version());
            UUID document=UUID.randomUUID();
            var reservations=jdbc.queryForList("""
                    SELECT id,location_id,quantity-issued-released AS amount FROM stock_reservation
                    WHERE factory_id=? AND lot_id=? AND quantity>issued+released ORDER BY location_id,id FOR UPDATE
                    """,factory,lot);
            for(var row:reservations) {
                UUID reservation=id(row,"id");
                long amount=number(row,"amount");
                stock.post(factory,lot,id(row,"location_id"),document,reservation,"RECALL_RESERVATION_RELEASE",0,-amount,reservation);
                jdbc.update("UPDATE stock_reservation SET released=released+? WHERE factory_id=? AND id=?",amount,factory,reservation);
            }
            stock.changeState(factory,locked.lot(),"ISOLATED",document);
            return commands.audit(scope,"LOT_REISOLATED",lot,input.version()+1,ApiError.requestId(request),
                    Map.of("reason",reason,"documentId",document));
        });
    }

    @PostMapping("/{lot}/dispositions")
    @Transactional
    public Object propose(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID lot,
                          @RequestHeader("Idempotency-Key") UUID key,@Valid @RequestBody Proposal input,HttpServletRequest request) {
        var scope=access.require(factory,UUID.fromString(actor),true,QUALITY_INSPECTOR);
        if((input.kind()==Kind.REINSPECT)!=(input.passed()!=null)) throw ApiException.invalid("仅复检须给出整批判定。");
        return commands.once(scope,"propose-lot-disposition",key,List.of(lot,input),()->{
            var locked=lockLot(factory,lot);
            requireIsolated(locked.lot());
            var balance=eligibleBalance(factory,lot);
            long amount=total(balance);
            if(amount==0) throw ApiException.conflict("LOT_NO_REMAINING_STOCK","批次没有在库隔离余量。");
            boolean raw=locked.run()==null;
            if((input.kind()==Kind.REWORK&&raw)||(input.kind()==Kind.RETURN_SUPPLIER&&!raw)) {
                throw ApiException.conflict("DISPOSITION_NOT_APPLICABLE","处置方式与批次来源不匹配。");
            }
            var original=raw?data.require("SELECT id,state,quantity FROM incoming_inspection WHERE factory_id=? AND receipt_line_id=?",
                    factory,locked.lot().receiptLine()):data.require("SELECT id,state,quantity FROM final_inspection WHERE factory_id=? AND lot_id=?",factory,lot);
            state(original,"APPROVED");
            if(input.kind()==Kind.REWORK) requireWholeFinished(factory,lot,amount,original);
            UUID prior=jdbc.queryForList("""
                    SELECT id FROM lot_disposition WHERE factory_id=? AND lot_id=? AND kind='REINSPECT' AND state='APPROVED'
                    ORDER BY decided_at DESC LIMIT 1
                    """,UUID.class,factory,lot).stream().findFirst().orElse(null);
            UUID id=UUID.randomUUID();
            if(jdbc.update("""
                    INSERT INTO lot_disposition(factory_id,id,lot_id,kind,quantity,reason,passed,requested_by,original_iqc_id,original_fqc_id,prior_id)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (factory_id,lot_id) WHERE state='PENDING' DO NOTHING
                    """,factory,id,lot,input.kind().name(),amount,input.reason().trim(),input.passed(),scope.actor(),
                    raw?id(original,"id"):null,raw?null:id(original,"id"),prior)==0) {
                throw ApiException.conflict("DISPOSITION_PENDING","该批已被另一项质量处置占用。");
            }
            return commands.audit(scope,"LOT_DISPOSITION_REQUESTED",id,1,ApiError.requestId(request),Map.of("lotId",lot,"kind",input.kind()));
        });
    }

    @PostMapping("/{lot}/dispositions/{id}/{decision:approve|return}")
    @Transactional
    public Object decide(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID lot,
                         @PathVariable UUID id,@PathVariable String decision,@RequestHeader("Idempotency-Key") UUID key,
                         @Valid @RequestBody Decision input,HttpServletRequest request) {
        var scope=access.require(factory,UUID.fromString(actor),true,QUALITY_APPROVER);
        boolean approve=decision.equals("approve");
        String note=approve?"":reason(input.reason());
        return commands.once(scope,"decide-lot-disposition",key,List.of(lot,id,decision,input.version(),note),()->{
            var locked=lockLot(factory,lot);
            var row=data.require("SELECT * FROM lot_disposition WHERE factory_id=? AND lot_id=? AND id=? FOR UPDATE",factory,lot,id);
            state(row,"PENDING");version(row,input.version());otherActor(scope.actor(),row.get("requested_by"));
            UUID rework=null;
            if(approve) {
                requireIsolated(locked.lot());
                var balances=eligibleBalance(factory,lot);
                long amount=number(row,"quantity");
                if(total(balances)!=amount) throw ApiException.conflict("INSPECTION_BALANCE_CHANGED","隔离余量已变化，请退回复核。");
                var kind=Kind.valueOf((String)row.get("kind"));
                switch(kind) {
                    case REINSPECT -> {
                        if(Boolean.TRUE.equals(row.get("passed"))) stock.changeState(factory,locked.lot(),"RELEASED",id);
                    }
                    case RETURN_SUPPLIER,SCRAP -> {
                        for(var item:balances) {
                            UUID location=id(item,"location_id");
                            stock.post(factory,lot,location,id,location,kind.name(),-number(item,"on_hand"),0,locked.lot().receiptLine());
                        }
                        stock.changeState(factory,locked.lot(),kind==Kind.SCRAP?"SCRAPPED":"RETURNED_TO_SUPPLIER",id);
                        if(locked.run()!=null) {
                            runs.releaseOutput(factory,locked.run().workId(),locked.execution(),amount);
                        }
                    }
                    case REWORK -> {
                        var original=data.require("SELECT quantity FROM final_inspection WHERE factory_id=? AND id=?",
                                factory,id(row,"original_fqc_id"));
                        requireWholeFinished(factory,lot,amount,original);
                        rework=UUID.randomUUID();
                        jdbc.update("""
                                INSERT INTO execution_batch(factory_id,id,work_order_id,target,rework_lot_id)
                                VALUES (?,?,?,?,?)
                                """,factory,rework,locked.run().workId(),amount,lot);
                        runs.copySteps(factory,rework,id(locked.run().work(),"route_id"));
                        stock.changeState(factory,locked.lot(),"REWORK_HELD",id);
                    }
                }
            }
            jdbc.update("""
                    UPDATE lot_disposition SET state=?,version=version+1,decided_by=?,decision_reason=?,
                        new_execution_id=?,decided_at=statement_timestamp() WHERE factory_id=? AND id=?
                    """,approve?"APPROVED":"RETURNED",scope.actor(),note,rework,factory,id);
            return commands.audit(scope,approve?"LOT_DISPOSITION_APPROVED":"LOT_DISPOSITION_RETURNED",id,input.version()+1,
                    ApiError.requestId(request),Map.of("lotId",lot,"kind",row.get("kind")));
        });
    }

    private LockedLot lockLot(UUID factory,UUID lot) {
        UUID execution=id(data.require("SELECT execution_id FROM stock_lot WHERE factory_id=? AND id=?",factory,lot),"execution_id");
        var run=execution==null?null:runs.lockRun(factory,execution);
        return new LockedLot(stock.lockLot(factory,lot),execution,run);
    }

    private List<Map<String,Object>> eligibleBalance(UUID factory,UUID lot) {
        if(Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS(SELECT 1 FROM material_issue WHERE factory_id=? AND lot_id=? AND issued>consumed+returned)
                """,Boolean.class,factory,lot))) throw ApiException.conflict("LINE_MATERIAL_REMAINS","请先退清该批线边未耗数量。");
        return jdbc.queryForList("""
                SELECT location_id,on_hand FROM stock_balance WHERE factory_id=? AND lot_id=? AND on_hand>0
                ORDER BY location_id FOR UPDATE
                """,factory,lot);
    }

    private void requireWholeFinished(UUID factory,UUID lot,long amount,Map<String,Object> original) {
        if(amount!=number(original,"quantity")||Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS(SELECT 1 FROM shipment_line WHERE factory_id=? AND lot_id=?)
                """,Boolean.class,factory,lot))) {
            throw ApiException.conflict("REWORK_REQUIRES_FULL_LOT","返工须使用完整在手且从未发货的成品批。");
        }
    }

    private static long total(List<Map<String,Object>> balances) { return balances.stream().mapToLong(row->number(row,"on_hand")).reduce(0,BusinessData::add); }

    private static void requireIsolated(StockLedger.Lot lot) {
        if(!"ISOLATED".equals(lot.state())) throw ApiException.conflict("LOT_STATE_CONFLICT","请先隔离目标批次。");
    }

    private static String reason(String value) {
        if(value==null||value.isBlank()) throw ApiException.invalid("请输入原因。");
        return value.trim();
    }

    enum Kind { REINSPECT,SCRAP,RETURN_SUPPLIER,REWORK }
    record Decision(@Min(1) long version,@Size(max=500) String reason) {}
    record Proposal(@NotNull Kind kind,@NotBlank @Size(max=2000) String reason,Boolean passed) {}
    private record LockedLot(StockLedger.Lot lot,UUID execution,ProductionRuns.LockedRun run) {}
}
