package io.manulattice.production;

import static io.manulattice.identity.IdentityTypes.Role.*;
import static io.manulattice.operations.BusinessData.*;

import io.manulattice.http.ApiError;
import io.manulattice.http.ApiException;
import io.manulattice.identity.FactoryAuthorization;
import io.manulattice.identity.FactoryAuthorization.Scope;
import io.manulattice.identity.IdentityTypes.Role;
import io.manulattice.inventory.ledger.StockLedger;
import io.manulattice.operations.BusinessCommands;
import io.manulattice.operations.BusinessData;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/factories/{factory}/recalls")
class QualityRecallController {
    private static final Role[] PARTICIPANTS = {QUALITY_INSPECTOR, QUALITY_APPROVER, WAREHOUSE, OPERATOR, SALES};
    private static final String CASES = """
            SELECT c.id,c.number,c.state,c.version,c.reason,c.opened_by AS "openedBy",c.submitted_by AS "submittedBy",
                   c.snapshot_at AS "snapshotAt",c.decision_note AS "decisionNote",c.source_lot_id AS "sourceLotId",
                   l.number AS "sourceLotNumber"
            FROM quality_recall c JOIN stock_lot l ON (l.factory_id,l.id)=(c.factory_id,c.source_lot_id)
            WHERE c.factory_id=?
            """;
    private static final String VISIBLE = """
            AND (? OR EXISTS (SELECT 1 FROM quality_recall_item i
                WHERE (i.factory_id,i.recall_id)=(c.factory_id,c.id) AND i.owner_id=?))
            """;
    private final JdbcTemplate jdbc;
    private final BusinessData data;
    private final FactoryAuthorization access;
    private final BusinessCommands commands;
    private final ManufacturingTrace trace;
    private final ProductionRuns runs;
    private final StockLedger stock;

    QualityRecallController(JdbcTemplate jdbc, BusinessData data, FactoryAuthorization access, BusinessCommands commands,
                            ManufacturingTrace trace, ProductionRuns runs, StockLedger stock) {
        this.jdbc=jdbc;
        this.data=data;
        this.access=access;
        this.commands=commands;
        this.trace=trace;
        this.runs=runs;
        this.stock=stock;
    }

    @GetMapping
    @Transactional(readOnly=true, isolation=Isolation.REPEATABLE_READ)
    public Object list(@PathVariable UUID factory,@AuthenticationPrincipal(expression="username") String actor,
                       @RequestParam(defaultValue="0") @Min(0) int offset,@RequestParam(defaultValue="21") @Min(1) @Max(100) int size) {
        var scope=access.require(factory,UUID.fromString(actor),false,PARTICIPANTS);
        return jdbc.queryForList(CASES+VISIBLE+"ORDER BY (c.state='CLOSED'),c.opened_at DESC,c.id LIMIT ? OFFSET ?",
                factory,quality(scope),scope.actor(),size,offset);
    }

    @GetMapping("/{recall}")
    @Transactional(readOnly=true, isolation=Isolation.REPEATABLE_READ)
    public Object detail(@PathVariable UUID factory,@PathVariable UUID recall,@AuthenticationPrincipal(expression="username") String actor) {
        var scope=access.require(factory,UUID.fromString(actor),false,PARTICIPANTS);
        var result=data.require(CASES+VISIBLE+"AND c.id=?",factory,quality(scope),scope.actor(),recall);
        result.put("items",jdbc.queryForList("""
                SELECT i.id,i.kind,i.target_id AS "targetId",i.target_number AS "targetNumber",i.quantity::text,i.unit,i.version,
                    i.owner_id AS "ownerId",a.username AS owner,i.completed_at AS "completedAt",i.evidence,
                    i.execution_id AS "executionId",i.work_id AS "workId"
                FROM quality_recall_item i LEFT JOIN account a ON a.id=i.owner_id
                WHERE i.factory_id=? AND i.recall_id=? AND (? OR i.owner_id=?) ORDER BY i.kind,i.target_number,i.id
                """,factory,recall,quality(scope),scope.actor()));
        return result;
    }

    @PostMapping
    @Transactional
    public Object open(@PathVariable UUID factory,@AuthenticationPrincipal(expression="username") String actor,
                       @RequestHeader("Idempotency-Key") UUID key,@Valid @RequestBody Open input,HttpServletRequest request) {
        var scope=access.require(factory,UUID.fromString(actor),true,QUALITY_INSPECTOR,QUALITY_APPROVER);
        return commands.once(scope,"open-quality-recall",key,List.of(input.sourceLotId(),input.reason().strip()),()->{
            UUID recall=UUID.randomUUID();
            data.require("SELECT id FROM stock_lot WHERE factory_id=? AND id=?",factory,input.sourceLotId());
            int inserted=jdbc.update("""
                    INSERT INTO quality_recall(factory_id,id,source_lot_id,reason,opened_by) VALUES(?,?,?,?,?)
                    ON CONFLICT (factory_id,source_lot_id) WHERE state<>'CLOSED' DO NOTHING
                    """,factory,recall,input.sourceLotId(),input.reason().strip(),scope.actor());
            if(inserted==0) throw ApiException.conflict("RECALL_EXISTS","该来源批次已有进行中的召回单。");
            int count=addItems(factory,recall,trace.recallImpact(factory,input.sourceLotId()));
            if(count==0) throw ApiException.conflict("RECALL_NO_IMPACT","当前批次未发现需要处置的库存、在制或已发记录。");
            return commands.audit(scope,"QUALITY_RECALL_OPENED",recall,1,ApiError.requestId(request),
                    Map.of("sourceLotId",input.sourceLotId(),"impactItems",count));
        });
    }

    @PostMapping("/{recall}/items/{item}/assign")
    @Transactional
    public Object assign(@PathVariable UUID factory,@PathVariable UUID recall,@PathVariable UUID item,
                         @AuthenticationPrincipal(expression="username") String actor,@RequestHeader("Idempotency-Key") UUID key,
                         @Valid @RequestBody Assign input,HttpServletRequest request) {
        var scope=access.require(factory,UUID.fromString(actor),true,QUALITY_INSPECTOR,QUALITY_APPROVER);
        return commands.once(scope,"assign-quality-recall-item",key,List.of(recall,item,input.version(),input.owner().strip()),()->{
            state(lockCase(factory,recall),"OPEN");
            checkItem(factory,recall,item,input.version());
            UUID owner=id(data.require("""
                    SELECT a.id FROM account a JOIN factory_membership m ON m.account_id=a.id
                    WHERE a.username=? AND a.active AND m.active AND m.factory_id=? AND EXISTS (
                      SELECT 1 FROM membership_role r WHERE (r.factory_id,r.account_id)=(m.factory_id,m.account_id)
                        AND r.role_code IN ('QUALITY_INSPECTOR','QUALITY_APPROVER','WAREHOUSE','OPERATOR','SALES'))
                    """,input.owner().strip(),factory),"id");
            jdbc.update("UPDATE quality_recall_item SET owner_id=?,version=version+1 WHERE factory_id=? AND recall_id=? AND id=?",
                    owner,factory,recall,item);
            return commands.audit(scope,"QUALITY_RECALL_ITEM_ASSIGNED",item,input.version()+1,ApiError.requestId(request),
                    Map.of("recallId",recall,"ownerId",owner));
        });
    }

    @PostMapping("/{recall}/items/{item}/complete")
    @Transactional
    public Object complete(@PathVariable UUID factory,@PathVariable UUID recall,@PathVariable UUID item,
                           @AuthenticationPrincipal(expression="username") String actor,@RequestHeader("Idempotency-Key") UUID key,
                           @Valid @RequestBody Evidence input,HttpServletRequest request) {
        var scope=access.require(factory,UUID.fromString(actor),true,PARTICIPANTS);
        var assigned=data.require("SELECT owner_id FROM quality_recall_item WHERE factory_id=? AND recall_id=? AND id=? AND owner_id=?",
                factory,recall,item,scope.actor());
        return commands.once(scope,"complete-quality-recall-item",key,List.of(recall,item,input.version(),input.evidence().strip()),()->{
            var header=lockCase(factory,recall);
            state(header,"OPEN");
            var row=checkItem(factory,recall,item,input.version());
            if(!Objects.equals(row.get("owner_id"),assigned.get("owner_id"))) throw ApiException.notFound();
            boolean blocked=trace.recallImpact(factory,id(header,"source_lot_id")).stream()
                    .anyMatch(impact->impact.kind().equals(row.get("kind")) && impact.id().equals(row.get("target_id")) && impact.blocked());
            if(blocked) throw ApiException.conflict("RECALL_IMPACT_ACTIVE","先办理隔离、线边退料或在制结算，再确认此项处置。");
            jdbc.update("""
                    UPDATE quality_recall_item SET completed_at=statement_timestamp(),evidence=?,version=version+1
                    WHERE factory_id=? AND recall_id=? AND id=?
                    """,input.evidence().strip(),factory,recall,item);
            return commands.audit(scope,"QUALITY_RECALL_ITEM_COMPLETED",item,input.version()+1,ApiError.requestId(request),
                    Map.of("recallId",recall));
        });
    }

    @PostMapping("/{recall}/items/{item}/reopen")
    @Transactional
    public Object reopen(@PathVariable UUID factory,@PathVariable UUID recall,@PathVariable UUID item,
                         @AuthenticationPrincipal(expression="username") String actor,@RequestHeader("Idempotency-Key") UUID key,
                         @Valid @RequestBody Reopen input,HttpServletRequest request) {
        var scope=access.require(factory,UUID.fromString(actor),true,QUALITY_INSPECTOR,QUALITY_APPROVER);
        String reason=input.reason().strip();
        return commands.once(scope,"reopen-quality-recall-item",key,List.of(recall,item,input.version(),reason),()->{
            state(lockCase(factory,recall),"OPEN");
            var row=itemVersion(factory,recall,item,input.version());
            if(row.get("completed_at")==null) throw ApiException.conflict("RECALL_ITEM_OPEN","此影响项仍待处置。");
            jdbc.update("""
                    UPDATE quality_recall_item SET completed_at=NULL,evidence=NULL,version=version+1
                    WHERE factory_id=? AND recall_id=? AND id=?
                    """,factory,recall,item);
            return commands.audit(scope,"QUALITY_RECALL_ITEM_REOPENED",item,input.version()+1,ApiError.requestId(request),
                    Map.of("recallId",recall,"reason",reason,"previousEvidence",row.get("evidence"),
                            "previousOwnerId",row.get("owner_id"),"previousCompletedAt",row.get("completed_at").toString()));
        });
    }

    @PostMapping("/{recall}/{action:refresh|submit|approve|return|withdraw}")
    @Transactional
    public Object transition(@PathVariable UUID factory,@PathVariable UUID recall,@PathVariable String action,
                             @AuthenticationPrincipal(expression="username") String actor,@RequestHeader("Idempotency-Key") UUID key,
                             @Valid @RequestBody Decision input,HttpServletRequest request) {
        boolean review=action.equals("approve") || action.equals("return");
        boolean withdraw=action.equals("withdraw");
        var scope=review ? access.require(factory,UUID.fromString(actor),true,QUALITY_APPROVER)
                : access.require(factory,UUID.fromString(actor),true,QUALITY_INSPECTOR,QUALITY_APPROVER);
        String note=input.note()==null?"":input.note().strip();
        if(review && note.isEmpty()) throw ApiException.invalid("请填写审批意见。");
        if(withdraw && note.isEmpty()) throw ApiException.invalid("请填写撤回原因。");
        return commands.once(scope,"quality-recall-"+action,key,List.of(recall,input.version(),note),()->{
            var header=lockCase(factory,recall);
            version(header,input.version());
            state(header,review || withdraw ? "PENDING" : "OPEN");
            UUID source=id(header,"source_lot_id");
            if(withdraw && !scope.actor().equals(header.get("submitted_by"))) throw ApiException.forbidden();
            if(review) {
                otherActor(scope.actor(),header.get("opened_by"));
                otherActor(scope.actor(),header.get("submitted_by"));
            }
            int newItems=0;
            switch(action) {
                case "refresh" -> {
                    newItems=addItems(factory,recall,trace.recallImpact(factory,source));
                    jdbc.update("UPDATE quality_recall SET snapshot_at=statement_timestamp(),version=version+1 WHERE factory_id=? AND id=?",factory,recall);
                }
                case "submit" -> {
                    verifyReady(factory,recall,source);
                    jdbc.update("UPDATE quality_recall SET state='PENDING',submitted_by=?,decision_note=NULL,version=version+1 WHERE factory_id=? AND id=?",
                            scope.actor(),factory,recall);
                }
                case "approve" -> {
                    verifyReady(factory,recall,source);
                    jdbc.update("""
                            UPDATE quality_recall SET state='CLOSED',closed_by=?,closed_at=statement_timestamp(),decision_note=?,version=version+1
                            WHERE factory_id=? AND id=?
                            """,scope.actor(),note,factory,recall);
                }
                case "return", "withdraw" -> jdbc.update("UPDATE quality_recall SET state='OPEN',submitted_by=NULL,decision_note=?,version=version+1 WHERE factory_id=? AND id=?",
                        withdraw ? null : note,factory,recall);
                default -> throw new IllegalStateException("Unexpected recall transition " + action);
            }
            return commands.audit(scope,"QUALITY_RECALL_"+action.toUpperCase(java.util.Locale.ROOT),recall,input.version()+1,
                    ApiError.requestId(request),Map.of("note",note,"newItems",newItems));
        });
    }

    private void verifyReady(UUID factory, UUID recall, UUID source) {
        var first=trace.recallImpact(factory,source);
        // Inventory and production commands acquire work, execution, and lot locks in this order.
        first.stream().map(ManufacturingTrace.Impact::workId).filter(Objects::nonNull).distinct().sorted().forEach(id->runs.lockWork(factory,id));
        first.stream().map(ManufacturingTrace.Impact::executionId).filter(Objects::nonNull).distinct().sorted().forEach(id->
                data.require("SELECT id FROM execution_batch WHERE factory_id=? AND id=? FOR UPDATE",factory,id));
        first.stream().filter(item->item.kind().equals("LOT")).map(ManufacturingTrace.Impact::id).distinct().sorted()
                .forEach(id->stock.lockLot(factory,id));
        var latest=trace.recallImpact(factory,source);
        var locked=first.stream().map(ManufacturingTrace.Impact::key).collect(Collectors.toSet());
        var items=jdbc.queryForList("SELECT kind,target_id,completed_at FROM quality_recall_item WHERE factory_id=? AND recall_id=?",factory,recall);
        var tracked=items.stream().map(item->item.get("kind")+":"+item.get("target_id")).collect(Collectors.toSet());
        if(latest.stream().anyMatch(item->!locked.contains(item.key()) || (item.actionable()&&!tracked.contains(item.key())))) {
            throw ApiException.conflict("RECALL_IMPACT_CHANGED","发现新的影响记录，请刷新召回范围后重新处置。");
        }
        if(latest.stream().anyMatch(ManufacturingTrace.Impact::blocked) || items.stream().anyMatch(item->item.get("completed_at")==null)) {
            throw ApiException.conflict("RECALL_INCOMPLETE","仍有待处置记录或尚未隔离、退料、结算的影响项。");
        }
    }

    private int addItems(UUID factory,UUID recall,List<ManufacturingTrace.Impact> impacts) {
        int count=0;
        for(var item:impacts) {
            if(!item.actionable()) continue;
            count+=jdbc.update("""
                    INSERT INTO quality_recall_item(factory_id,recall_id,id,kind,target_id,target_number,quantity,unit,execution_id,work_id)
                    VALUES(?,?,?,?,?,?,?::numeric,?,?,?) ON CONFLICT (factory_id,recall_id,kind,target_id) DO NOTHING
                    """,factory,recall,UUID.randomUUID(),item.kind(),item.id(),item.number(),item.quantity(),item.unit(),item.executionId(),item.workId());
        }
        return count;
    }

    private Map<String,Object> lockCase(UUID factory,UUID recall) {
        return data.require("SELECT * FROM quality_recall WHERE factory_id=? AND id=? FOR UPDATE",factory,recall);
    }

    private Map<String,Object> checkItem(UUID factory,UUID recall,UUID item,long expected) {
        var row=itemVersion(factory,recall,item,expected);
        if(row.get("completed_at")!=null) throw ApiException.conflict("RECALL_ITEM_COMPLETED","此影响项已完成处置。");
        return row;
    }

    private Map<String,Object> itemVersion(UUID factory,UUID recall,UUID item,long expected) {
        var row=data.require("SELECT * FROM quality_recall_item WHERE factory_id=? AND recall_id=? AND id=?",factory,recall,item);
        version(row,expected);
        return row;
    }

    private static boolean quality(Scope scope) {
        return scope.roles().contains(QUALITY_INSPECTOR) || scope.roles().contains(QUALITY_APPROVER);
    }

    record Open(@NotNull UUID sourceLotId,@NotBlank @Size(max=1000) String reason) {}
    record Assign(@Min(1) long version,@NotBlank @Size(max=64) String owner) {}
    record Evidence(@Min(1) long version,@NotBlank @Size(max=1000) String evidence) {}
    record Reopen(@Min(1) long version,@NotBlank @Size(max=1000) String reason) {}
    record Decision(@Min(1) long version,@Size(max=1000) String note) {}
}
