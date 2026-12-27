package io.manulattice.production;

import static io.manulattice.identity.IdentityTypes.Role.*;
import static io.manulattice.operations.BusinessData.*;

import io.manulattice.http.ApiError;
import io.manulattice.http.ApiException;
import io.manulattice.identity.FactoryAuthorization;
import io.manulattice.maintenance.DeviceAvailability;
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
@RequestMapping("/api/v1/factories/{factory}/production/quality")
public class ProcessQualityController {
    private static final String INSPECTIONS = """
            SELECT q.id,q.state,q.version,q.quantity::text,q.passed,q.evidence,q.submitted_by AS "submittedBy",
                e.id AS "executionId",e.number AS "executionNumber",s.position,o.name AS operation,p.criteria,p.revision AS "specRevision"
            FROM process_inspection q JOIN execution_step s ON (q.factory_id,q.step_id)=(s.factory_id,s.id)
            JOIN operation_definition o ON (s.factory_id,s.operation_id)=(o.factory_id,o.id)
            JOIN process_spec p ON (s.factory_id,s.process_spec_id)=(p.factory_id,p.id)
            JOIN execution_batch e ON (s.factory_id,s.execution_id)=(e.factory_id,e.id)
            WHERE q.factory_id=? AND (? OR q.state<>'DRAFT')
            """;

    private static final String EXCEPTION_EVIDENCE = """
            EXISTS(SELECT 1 FROM execution_step s
              WHERE (s.factory_id,s.execution_id)=(e.factory_id,e.id) AND (
                EXISTS(SELECT 1 FROM process_inspection q WHERE (q.factory_id,q.step_id)=(s.factory_id,s.id)
                   AND q.state='APPROVED' AND NOT q.passed)
                OR (s.state='RUNNING' AND EXISTS(SELECT 1 FROM device_downtime d
                   WHERE (d.factory_id,d.device_id)=(s.factory_id,s.actual_device_id) AND d.kind='ACTUAL'
                     AND (d.ends_at IS NULL OR d.ends_at>s.started_at)))))
            """;

    private final JdbcTemplate jdbc;
    private final BusinessData data;
    private final BusinessCommands commands;
    private final FactoryAuthorization access;
    private final ProductionRuns runs;
    private final DeviceAvailability devices;

    ProcessQualityController(JdbcTemplate jdbc,BusinessData data,BusinessCommands commands,FactoryAuthorization access,
                             ProductionRuns runs,DeviceAvailability devices) {
        this.jdbc=jdbc;this.data=data;this.commands=commands;this.access=access;this.runs=runs;this.devices=devices;
    }

    @GetMapping
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Object list(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,
                       @RequestParam(defaultValue="0") @Min(0) int offset) {
        var scope=access.require(factory,UUID.fromString(actor),false,QUALITY_INSPECTOR,QUALITY_APPROVER);
        return jdbc.queryForList(INSPECTIONS + "ORDER BY (q.state='APPROVED'),e.number DESC,s.position LIMIT 100 OFFSET ?",
                factory,scope.roles().contains(QUALITY_INSPECTOR),offset);
    }

    @GetMapping("/{id}")
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Object detail(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID id) {
        var scope=access.require(factory,UUID.fromString(actor),false,QUALITY_INSPECTOR,QUALITY_APPROVER);
        return data.require(INSPECTIONS + "AND q.id=?",factory,scope.roles().contains(QUALITY_INSPECTOR),id);
    }

    @PostMapping("/{id}/submit")
    @Transactional
    public Object submit(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID id,
                         @RequestHeader("Idempotency-Key") UUID key,@Valid @RequestBody Observation input,HttpServletRequest request) {
        var scope=access.require(factory,UUID.fromString(actor),true,QUALITY_INSPECTOR);
        return commands.once(scope,"submit-process-inspection",key,List.of(id,input),()->{
            var row=lockReport(factory,id);
            version(row,input.version());state(row,"DRAFT");
            jdbc.update("UPDATE process_inspection SET state='PENDING',version=version+1,passed=?,evidence=?,submitted_by=?,decided_by=NULL WHERE factory_id=? AND id=?",
                    input.passed(),input.evidence().trim(),scope.actor(),factory,id);
            return commands.audit(scope,"PROCESS_QC_SUBMITTED",id,input.version()+1,ApiError.requestId(request),Map.of("passed",input.passed()));
        });
    }

    @PostMapping("/{id}/{decision:approve|return}")
    @Transactional
    public Object decide(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID id,
                         @PathVariable String decision,@RequestHeader("Idempotency-Key") UUID key,@Valid @RequestBody Decision input,
                         HttpServletRequest request) {
        var scope=access.require(factory,UUID.fromString(actor),true,QUALITY_APPROVER);
        return commands.once(scope,"process-inspection-"+decision,key,List.of(id,input.version()),()->{
            var row=lockReport(factory,id);
            version(row,input.version());state(row,"PENDING");otherActor(scope.actor(),row.get("submitted_by"));
            boolean approve=decision.equals("approve");
            jdbc.update("UPDATE process_inspection SET state=?,decided_by=?,version=version+1 WHERE factory_id=? AND id=?",
                    approve?"APPROVED":"DRAFT",scope.actor(),factory,id);
            return commands.audit(scope,approve?"PROCESS_QC_APPROVED":"PROCESS_QC_RETURNED",id,input.version()+1,
                    ApiError.requestId(request),Map.of("passed",row.get("passed")));
        });
    }

    @GetMapping("/exceptions")
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Object exceptions(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,
                             @RequestParam(defaultValue="0") @Min(0) int offset) {
        access.require(factory,UUID.fromString(actor),false,OPERATOR,QUALITY_INSPECTOR,QUALITY_APPROVER);
        return jdbc.queryForList("""
                SELECT x.id,x.version,x.state,x.reason,x.submitted_by AS "submittedBy",e.number AS "executionNumber",e.id AS "executionId"
                FROM execution_exception x JOIN execution_batch e ON (x.factory_id,x.execution_id)=(e.factory_id,e.id)
                WHERE x.factory_id=? ORDER BY (x.state='PENDING') DESC,e.number DESC,x.id LIMIT 100 OFFSET ?
                """,factory,offset);
    }

    @GetMapping("/exception-candidates")
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Object candidates(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,
                             @RequestParam(required=false) UUID id,@RequestParam(defaultValue="") @Size(max=100) String q,
                             @RequestParam(defaultValue="0") @Min(0) int offset,@RequestParam(defaultValue="21") @Min(1) @Max(100) int size) {
        access.require(factory,UUID.fromString(actor),false,OPERATOR,QUALITY_INSPECTOR);
        return jdbc.queryForList("""
                SELECT e.id,e.number AS code,w.number AS name
                FROM execution_batch e JOIN work_order w ON (e.factory_id,e.work_order_id)=(w.factory_id,w.id)
                WHERE e.factory_id=? AND e.id=coalesce(?,e.id) AND e.state='RUNNING'
                  AND (strpos(lower(e.number),lower(?))>0 OR strpos(lower(w.number),lower(?))>0)
                  AND NOT EXISTS(SELECT 1 FROM execution_exception x
                    WHERE (x.factory_id,x.execution_id)=(e.factory_id,e.id) AND x.state='PENDING')
                  AND
                """+EXCEPTION_EVIDENCE+"ORDER BY e.number DESC,e.id LIMIT ? OFFSET ?",factory,id,q.strip(),q.strip(),size,offset);
    }

    @PostMapping("/exceptions")
    @Transactional
    public Object requestException(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,
                                   @RequestHeader("Idempotency-Key") UUID key,@Valid @RequestBody ExceptionRequest input,
                                   HttpServletRequest request) {
        var scope=access.require(factory,UUID.fromString(actor),true,OPERATOR,QUALITY_INSPECTOR);
        return commands.once(scope,"request-execution-exception",key,input,()->{
            var run=runs.lockRun(factory,input.executionId());
            state(run.run(),"RUNNING");
            if(!hasExceptionEvidence(factory,input.executionId())) {
                throw ApiException.conflict("EXECUTION_EXCEPTION_UNSUPPORTED","工序没有已批准的不合格判定或实际停机记录。");
            }
            UUID id=UUID.randomUUID();
            if(jdbc.update("""
                    INSERT INTO execution_exception(factory_id,id,execution_id,reason,submitted_by)
                    VALUES (?,?,?,?,?) ON CONFLICT (factory_id,execution_id) WHERE state='PENDING' DO NOTHING
                    """,factory,id,input.executionId(),input.reason().trim(),scope.actor())==0) {
                throw ApiException.conflict("STATE_CONFLICT","此执行批已有异常结算单。");
            }
            return commands.audit(scope,"EXECUTION_EXCEPTION_REQUESTED",id,1,ApiError.requestId(request),Map.of("executionId",input.executionId()));
        });
    }

    @PostMapping("/exceptions/{id}/{action:withdraw|return}")
    @Transactional
    public Object dismiss(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID id,
                          @PathVariable String action,@RequestHeader("Idempotency-Key") UUID key,
                          @Valid @RequestBody Decision input,HttpServletRequest request) {
        boolean withdraw=action.equals("withdraw");
        var scope=withdraw?access.require(factory,UUID.fromString(actor),true,OPERATOR,QUALITY_INSPECTOR)
                :access.require(factory,UUID.fromString(actor),true,QUALITY_APPROVER);
        return commands.once(scope,action+"-execution-exception",key,List.of(id,input.version()),()->{
            UUID execution=id(data.require("SELECT execution_id FROM execution_exception WHERE factory_id=? AND id=?",factory,id),"execution_id");
            runs.lockRun(factory,execution);
            var row=data.require("SELECT * FROM execution_exception WHERE factory_id=? AND id=? FOR UPDATE",factory,id);
            version(row,input.version());state(row,"PENDING");
            if(withdraw) {
                if(!scope.actor().equals(row.get("submitted_by"))) throw ApiException.forbidden();
            } else otherActor(scope.actor(),row.get("submitted_by"));
            jdbc.update("""
                    UPDATE execution_exception SET state=?,decided_by=?,version=version+1 WHERE factory_id=? AND id=?
                    """,withdraw?"CANCELLED":"RETURNED",withdraw?null:scope.actor(),factory,id);
            return commands.audit(scope,withdraw?"EXECUTION_EXCEPTION_WITHDRAWN":"EXECUTION_EXCEPTION_RETURNED",id,input.version()+1,
                    ApiError.requestId(request),Map.of("executionId",execution));
        });
    }

    @PostMapping("/exceptions/{id}/approve")
    @Transactional
    public Object settle(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID id,
                         @RequestHeader("Idempotency-Key") UUID key,@Valid @RequestBody Decision input,HttpServletRequest request) {
        var scope=access.require(factory,UUID.fromString(actor),true,QUALITY_APPROVER);
        return commands.once(scope,"approve-execution-exception",key,List.of(id,input.version()),()->{
            UUID execution=id(data.require("SELECT execution_id FROM execution_exception WHERE factory_id=? AND id=?",factory,id),"execution_id");
            var run=runs.lockRun(factory,execution);
            state(run.run(),"RUNNING");
            var row=data.require("SELECT * FROM execution_exception WHERE factory_id=? AND id=? FOR UPDATE",factory,id);
            version(row,input.version());state(row,"PENDING");otherActor(scope.actor(),row.get("submitted_by"));
            if(runs.hasOpenMaterial(factory,execution)) throw ApiException.conflict("LINE_MATERIAL_REMAINS","请先释放预留并退清线边料。");
            if(!hasExceptionEvidence(factory,execution)) throw ApiException.conflict("EXECUTION_EXCEPTION_UNSUPPORTED","执行批当前无可结算的异常凭据。");
            jdbc.queryForList("""
                    SELECT DISTINCT device_id FROM (
                        SELECT b.device_id FROM device_booking b JOIN execution_step s ON (b.factory_id,b.step_id)=(s.factory_id,s.id)
                          WHERE s.factory_id=? AND s.execution_id=? AND b.active
                        UNION SELECT actual_device_id FROM execution_step WHERE factory_id=? AND execution_id=? AND state='RUNNING'
                    ) affected
                    """,UUID.class,factory,execution,factory,execution).stream().sorted().forEach(device->devices.lock(factory,device));
            jdbc.update("""
                    UPDATE device_booking b SET active=false FROM execution_step s
                    WHERE (b.factory_id,b.step_id)=(s.factory_id,s.id) AND s.factory_id=? AND s.execution_id=? AND b.active
                    """,factory,execution);
            jdbc.update("""
                    UPDATE execution_step SET state='ABORTED',finished_at=CASE WHEN started_at IS NOT NULL THEN statement_timestamp() END,
                        version=version+1,discrepancy_reason=? WHERE factory_id=? AND execution_id=? AND state<>'DONE'
                    """,row.get("reason"),factory,execution);
            long target=number(run.run(),"target");
            runs.freeCapacity(factory,run.workId(),target);
            jdbc.update("""
                    UPDATE execution_batch SET state='FINISHED',released_quota=target,settlement_reason=?,version=version+1
                    WHERE factory_id=? AND id=?
                    """,row.get("reason"),factory,execution);
            jdbc.update("""
                    UPDATE execution_exception SET state='APPROVED',decided_by=?,version=version+1 WHERE factory_id=? AND id=?
                    """,scope.actor(),factory,id);
            return commands.audit(scope,"EXECUTION_EXCEPTION_APPROVED",id,input.version()+1,ApiError.requestId(request),
                    Map.of("executionId",execution,"releasedQuota",Long.toString(target)));
        });
    }

    private boolean hasExceptionEvidence(UUID factory,UUID run) {
        return Boolean.TRUE.equals(jdbc.queryForObject("SELECT "+EXCEPTION_EVIDENCE+"FROM execution_batch e WHERE e.factory_id=? AND e.id=?",
                Boolean.class,factory,run));
    }

    private Map<String,Object> lockReport(UUID factory,UUID id) {
        runs.lockStep(factory,id(data.require("SELECT step_id FROM process_inspection WHERE factory_id=? AND id=?",factory,id),"step_id"));
        return data.require("SELECT * FROM process_inspection WHERE factory_id=? AND id=? FOR UPDATE",factory,id);
    }

    record Observation(@Min(1) long version,@NotNull Boolean passed,@NotBlank @Size(max=2000) String evidence) {}
    record Decision(@Min(1) long version) {}
    record ExceptionRequest(@NotNull UUID executionId,@NotBlank @Size(max=500) String reason) {}
}
