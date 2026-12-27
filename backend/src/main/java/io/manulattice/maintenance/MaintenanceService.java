package io.manulattice.maintenance;

import static io.manulattice.identity.IdentityTypes.Role.*;
import static io.manulattice.operations.BusinessData.*;

import io.manulattice.http.ApiException;
import io.manulattice.identity.FactoryAuthorization;
import io.manulattice.inventory.ledger.StockLedger;
import io.manulattice.operations.BusinessCommands;
import io.manulattice.operations.BusinessCommands.Receipt;
import io.manulattice.operations.BusinessData;
import jakarta.validation.constraints.*;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
class MaintenanceService {
    private static final String TASKS = """
            SELECT t.id,t.kind,t.state,t.version,t.due_date AS "dueDate",t.interval_days AS "intervalDays",t.description,
               t.assignee,t.completion,d.code AS "deviceCode",d.id AS "deviceId"
            FROM maintenance_task t JOIN device d ON (t.factory_id,t.device_id)=(d.factory_id,d.id)
            WHERE t.factory_id=?
            """;
    private final JdbcTemplate jdbc;
    private final BusinessData data;
    private final BusinessCommands commands;
    private final FactoryAuthorization access;
    private final DeviceAvailability availability;
    private final StockLedger stock;

    MaintenanceService(JdbcTemplate jdbc,BusinessData data,BusinessCommands commands,FactoryAuthorization access,
                          DeviceAvailability availability,StockLedger stock) {
        this.jdbc=jdbc;this.data=data;this.commands=commands;this.access=access;this.availability=availability;this.stock=stock;
    }

    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public List<Map<String,Object>> tasks(UUID factory,UUID actor,int offset) {
        access.require(factory,actor,false,MAINTENANCE,PLANNER,OPERATOR,WAREHOUSE);
        return jdbc.queryForList(TASKS+"ORDER BY (t.state='COMPLETE'),t.due_date,t.id LIMIT 100 OFFSET ?",factory,offset);
    }

    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Map<String,Object> task(UUID factory,UUID actor,UUID task) {
        access.require(factory,actor,false,MAINTENANCE,PLANNER,OPERATOR,WAREHOUSE);
        return data.require(TASKS+"AND t.id=?",factory,task);
    }

    @Transactional
    public Receipt create(UUID factory,UUID actor,UUID key,NewTask input,UUID requestId) {
        var scope=input.kind()==Kind.REPAIR?access.require(factory,actor,true,MAINTENANCE,OPERATOR)
                :access.require(factory,actor,true,MAINTENANCE);
        if(input.kind()==Kind.REPAIR?(input.dueDate()!=null||input.intervalDays()!=null):input.dueDate()==null) {
            throw ApiException.invalid("点检与保养须填写到期日，故障报修不使用周期计划。");
        }
        return commands.once(scope,"create-maintenance-task",key,input,()->{
            data.require("SELECT id FROM device WHERE factory_id=? AND id=?",factory,input.deviceId());
            UUID id=UUID.randomUUID();
            jdbc.update("""
                    INSERT INTO maintenance_task(factory_id,id,device_id,kind,description,interval_days,due_date)
                    VALUES (?,?,?,?,?,?,?)
                    """,factory,id,input.deviceId(),input.kind().name(),input.description().trim(),input.intervalDays(),input.dueDate());
            return commands.audit(scope,"MAINTENANCE_CREATED",id,1,requestId,Map.of("kind",input.kind()));
        });
    }

    @Transactional
    public Receipt transition(UUID factory,UUID actor,UUID task,String action,UUID key,TaskAction input,UUID requestId) {
        var scope=access.require(factory,actor,true,MAINTENANCE);
        boolean complete=action.equals("complete");
        if(complete&&(input.note()==null||input.note().isBlank())) throw ApiException.invalid("请记录维护结果。");
        return commands.once(scope,"maintenance-"+action,key,List.of(task,input),()->{
            var row=task(factory,task);
            version(row,input.version());state(row,complete?"IN_PROGRESS":"OPEN");
            UUID device=id(row,"device_id");
            availability.lock(factory,device);
            if(complete&&!scope.actor().equals(row.get("assignee"))) throw ApiException.forbidden();
            if(complete&&Boolean.TRUE.equals(jdbc.queryForObject("""
                    SELECT EXISTS(SELECT 1 FROM device_downtime WHERE factory_id=? AND task_id=? AND ends_at IS NULL)
                    """,Boolean.class,factory,task))) throw ApiException.conflict("DEVICE_DOWNTIME","请先恢复此维修单的实际停机。");
            jdbc.update("UPDATE maintenance_task SET state=?,version=version+1,assignee=?,completion=? WHERE factory_id=? AND id=?",
                    complete?"COMPLETE":"IN_PROGRESS",scope.actor(),complete?input.note().trim():null,factory,task);
            if(complete&&row.get("interval_days")!=null) {
                jdbc.update("""
                        INSERT INTO maintenance_task(factory_id,id,device_id,kind,description,interval_days,due_date)
                        SELECT factory_id,?,device_id,kind,description,interval_days,due_date+interval_days
                        FROM maintenance_task WHERE factory_id=? AND id=?
                        """,UUID.randomUUID(),factory,task);
            }
            return commands.audit(scope,complete?"MAINTENANCE_COMPLETED":"MAINTENANCE_CLAIMED",task,input.version()+1,
                    requestId,Map.of("deviceId",device));
        });
    }

    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public List<Map<String,Object>> intervals(UUID factory,UUID actor,UUID task) {
        access.require(factory,actor,false,MAINTENANCE,PLANNER,OPERATOR);
        data.require("SELECT id FROM maintenance_task WHERE factory_id=? AND id=?",factory,task);
        return jdbc.queryForList("""
                SELECT id,kind,version,starts_at AS start,ends_at AS "end" FROM device_downtime
                WHERE factory_id=? AND task_id=? ORDER BY starts_at,id
                """,factory,task);
    }

    @Transactional
    public Receipt stop(UUID factory,UUID actor,UUID task,UUID key,Stop input,UUID requestId) {
        var scope=access.require(factory,actor,true,MAINTENANCE);
        boolean planned=input.start()!=null;
        if(planned!=(input.end()!=null)||(planned&&!input.end().isAfter(input.start()))) throw ApiException.invalid("计划停机须填写有效起止时间。");
        return commands.once(scope,"maintenance-stop",key,List.of(task,input),()->{
            var row=task(factory,task);
            if("COMPLETE".equals(row.get("state"))) throw ApiException.conflict("STATE_CONFLICT","维护任务已完成。");
            UUID device=id(row,"device_id");
            availability.lock(factory,device);
            var now=availability.now();
            if(planned) {
                if(input.start().isBefore(now)) throw ApiException.invalid("计划停机须在未来。");
                if(Boolean.TRUE.equals(jdbc.queryForObject("""
                        SELECT EXISTS(SELECT 1 FROM device_booking b JOIN execution_step s ON (b.factory_id,b.step_id)=(s.factory_id,s.id)
                          WHERE b.factory_id=? AND b.device_id=? AND b.active AND s.state IN ('PLANNED','RUNNING')
                            AND b.starts_at<? AND b.ends_at>?)
                        """,Boolean.class,factory,device,input.end(),input.start()))) {
                    throw ApiException.conflict("DEVICE_BOOKING_OVERLAP","计划停机与已确认预约重叠。");
                }
            } else if(Boolean.TRUE.equals(jdbc.queryForObject("""
                    SELECT EXISTS(SELECT 1 FROM device_downtime WHERE factory_id=? AND device_id=? AND ends_at IS NULL)
                    """,Boolean.class,factory,device))) throw ApiException.conflict("DEVICE_ALREADY_STOPPED","已有未恢复的实际停机。");
            UUID id=UUID.randomUUID();
            jdbc.update("""
                    INSERT INTO device_downtime(factory_id,id,device_id,task_id,kind,starts_at,ends_at) VALUES (?,?,?,?,?,?,?)
                    """,factory,id,device,task,planned?"PLANNED":"ACTUAL",planned?input.start():now,input.end());
            return commands.audit(scope,planned?"DOWNTIME_PLANNED":"DEVICE_STOPPED",id,1,requestId,Map.of("deviceId",device));
        });
    }

    @Transactional
    public Receipt resume(UUID factory,UUID actor,UUID id,UUID key,TaskAction input,UUID requestId) {
        var scope=access.require(factory,actor,true,MAINTENANCE);
        return commands.once(scope,"resume-device",key,List.of(id,input.version()),()->{
            var pointer=data.require("SELECT device_id FROM device_downtime WHERE factory_id=? AND id=?",factory,id);
            UUID device=id(pointer,"device_id");
            availability.lock(factory,device);
            var row=data.require("SELECT * FROM device_downtime WHERE factory_id=? AND id=? FOR UPDATE",factory,id);
            version(row,input.version());
            if(row.get("ends_at")!=null) throw ApiException.conflict("STATE_CONFLICT","只能结束未恢复的实际停机。");
            jdbc.update("UPDATE device_downtime SET ends_at=statement_timestamp(),version=version+1 WHERE factory_id=? AND id=?",factory,id);
            return commands.audit(scope,"DEVICE_RESUMED",id,input.version()+1,requestId,Map.of("deviceId",device));
        });
    }

    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public List<Map<String,Object>> impact(UUID factory,UUID actor,UUID id) {
        access.require(factory,actor,false,MAINTENANCE,PLANNER,OPERATOR);
        data.require("SELECT id FROM device_downtime WHERE factory_id=? AND id=?",factory,id);
        return jdbc.queryForList("""
                SELECT s.id AS "stepId",s.execution_id AS "executionId",e.number AS "executionNumber",s.state,
                   b.id AS "bookingId",b.starts_at AS start,b.ends_at AS "end"
                FROM device_downtime d JOIN execution_step s ON s.factory_id=d.factory_id
                JOIN execution_batch e ON (s.factory_id,s.execution_id)=(e.factory_id,e.id)
                LEFT JOIN device_booking b ON (s.factory_id,s.id)=(b.factory_id,b.step_id) AND b.active
                WHERE d.factory_id=? AND d.id=? AND (
                   (b.device_id=d.device_id AND b.ends_at>d.starts_at AND (d.ends_at IS NULL OR b.starts_at<d.ends_at)
                        AND (d.kind='ACTUAL' OR s.state IN ('PLANNED','RUNNING')))
                   OR (s.actual_device_id=d.device_id AND s.started_at IS NOT NULL
                        AND (s.finished_at IS NULL OR s.finished_at>d.starts_at) AND (d.ends_at IS NULL OR s.started_at<d.ends_at))
                ) ORDER BY e.number,s.position
                """,factory,id);
    }

    @Transactional
    public Receipt spares(UUID factory,UUID actor,UUID task,UUID key,Spare input,UUID requestId) {
        var scope=access.require(factory,actor,true,WAREHOUSE);
        long amount=quantity(input.quantity(),false);
        return commands.once(scope,"issue-maintenance-spare",key,List.of(task,input),()->{
            var row=task(factory,task);
            version(row,input.version());state(row,"IN_PROGRESS");
            UUID event=UUID.randomUUID();
            var lot=stock.lockLot(factory,input.lotId());
            stock.requireReleased(lot);
            if(lot.receiptLine()==null) throw ApiException.conflict("FINISHED_LOT_NOT_SPARE","订单成品不能作为维修备件领用。");
            stock.post(factory,input.lotId(),input.locationId(),task,event,"MAINTENANCE_SPARE",-amount,0,null);
            jdbc.update("INSERT INTO maintenance_spare(factory_id,id,task_id,lot_id,location_id,quantity) VALUES (?,?,?,?,?,?)",
                    factory,event,task,input.lotId(),input.locationId(),amount);
            jdbc.update("UPDATE maintenance_task SET version=version+1 WHERE factory_id=? AND id=?",factory,task);
            return commands.audit(scope,"MAINTENANCE_SPARE_ISSUED",task,input.version()+1,requestId,Map.of("spareId",event));
        });
    }

    private Map<String,Object> task(UUID factory,UUID id) {
        return data.require("SELECT * FROM maintenance_task WHERE factory_id=? AND id=? FOR UPDATE",factory,id);
    }

    enum Kind { INSPECTION,SERVICE,REPAIR }
    record NewTask(@NotNull UUID deviceId,@NotNull Kind kind,@NotBlank @Size(max=500) String description,
                   LocalDate dueDate,@Min(1) @Max(365) Integer intervalDays) {}
    record TaskAction(@Min(1) long version,@Size(max=500) String note) {}
    record Stop(OffsetDateTime start,OffsetDateTime end) {}
    record Spare(@Min(1) long version,@NotNull UUID lotId,@NotNull UUID locationId,@NotNull @Size(max=19) String quantity) {}
}
