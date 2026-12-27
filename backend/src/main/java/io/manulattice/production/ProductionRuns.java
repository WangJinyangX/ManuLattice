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
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ProductionRuns {
    private static final String WORKS = """
            SELECT w.id,w.number,w.state,w.version,w.target::text,w.allocated::text,w.sales_line_id AS "salesLineId",
                m.code AS "materialCode",b.revision AS "bomRevision",p.revision AS "routeRevision"
            FROM work_order w JOIN material m ON (w.factory_id,w.material_id)=(m.factory_id,m.id)
            JOIN bill_of_materials b ON (w.factory_id,w.bom_id)=(b.factory_id,b.id)
            JOIN process_route p ON (w.factory_id,w.route_id)=(p.factory_id,p.id)
            WHERE w.factory_id=?
            """;
    private final JdbcTemplate jdbc;
    private final BusinessData data;
    private final FactoryAuthorization access;
    private final BusinessCommands commands;
    private final StockLedger stock;
    private final OrderFulfillment sales;

    ProductionRuns(JdbcTemplate jdbc, BusinessData data, FactoryAuthorization access, BusinessCommands commands,
                   StockLedger stock, OrderFulfillment sales) {
        this.jdbc=jdbc; this.data=data; this.access=access; this.commands=commands; this.stock=stock;this.sales=sales;
    }

    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public List<Map<String,Object>> works(UUID factory,UUID actor,int offset,int size) {
        access.require(factory,actor,false,PLANNER,OPERATOR,WAREHOUSE,SALES,QUALITY_INSPECTOR,QUALITY_APPROVER);
        return jdbc.queryForList(WORKS+"ORDER BY w.number DESC,w.id LIMIT ? OFFSET ?",factory,size,offset);
    }

    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Map<String,Object> work(UUID factory,UUID actor,UUID work) {
        access.require(factory,actor,false,PLANNER,OPERATOR,WAREHOUSE,SALES,QUALITY_INSPECTOR,QUALITY_APPROVER);
        return data.require(WORKS+"AND w.id=?",factory,work);
    }

    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public List<Map<String,Object>> executions(UUID factory,UUID actor,UUID work,int offset,int size) {
        access.require(factory,actor,false,PLANNER,OPERATOR,WAREHOUSE,SALES,QUALITY_INSPECTOR,QUALITY_APPROVER);
        data.require("SELECT id FROM work_order WHERE factory_id=? AND id=?",factory,work);
        return jdbc.queryForList("""
                SELECT id,number,state,target::text,produced::text,version,released_quota::text AS "releasedQuota"
                FROM execution_batch WHERE factory_id=? AND work_order_id=? ORDER BY number,id LIMIT ? OFFSET ?
                """,factory,work,size,offset);
    }

    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Map<String,Object> execution(UUID factory,UUID actor,UUID id) {
        access.require(factory,actor,false,PLANNER,OPERATOR,WAREHOUSE,SALES,QUALITY_INSPECTOR,QUALITY_APPROVER);
        var row=data.require("""
                SELECT e.id,e.number,e.state,e.version,e.target::text,e.produced::text,e.work_order_id AS "workId",
                    e.released_quota::text AS "releasedQuota",w.bom_id AS "bomId",w.number AS "workNumber",
                    l.id AS "finishedLotId",l.number AS "finishedLotNumber",r.id AS "reworkLotId",r.number AS "reworkLotNumber"
                FROM execution_batch e JOIN work_order w ON (e.factory_id,e.work_order_id)=(w.factory_id,w.id)
                LEFT JOIN stock_lot l ON (e.factory_id,e.id)=(l.factory_id,l.execution_id)
                LEFT JOIN stock_lot r ON (e.factory_id,e.rework_lot_id)=(r.factory_id,r.id)
                WHERE e.factory_id=? AND e.id=?
                """,factory,id);
        row.put("demand",row.get("reworkLotId")==null?sales.demand(factory,id(row,"bomId"),Long.parseLong((String)row.get("target")),id):List.of());
        row.put("steps",jdbc.queryForList("""
                SELECT e.id,e.version,e.position,e.state,o.code AS "operationCode",o.name AS "operationName",
                    e.input::text,e.good::text,e.bad::text,e.started_at AS "startedAt",e.finished_at AS "finishedAt",
                    a.code AS "actualDevice",b.id AS "bookingId",b.device_id AS "bookingDeviceId",p.code AS "bookingDevice",
                    b.starts_at AS "bookingStart",b.ends_at AS "bookingEnd",
                    CASE WHEN e.state='DONE' AND e.process_spec_id IS NOT NULL AND e.good>0
                              AND (q.state='APPROVED' AND q.passed) IS NOT TRUE
                         THEN CASE WHEN q.state='APPROVED' AND q.passed=false THEN 'PROCESS_INSPECTION_FAILED'
                                   ELSE 'WAIT_PROCESS_INSPECTION' END END AS "qualityBlock"
                FROM execution_step e JOIN operation_definition o ON (e.factory_id,e.operation_id)=(o.factory_id,o.id)
                LEFT JOIN device a ON (e.factory_id,e.actual_device_id)=(a.factory_id,a.id)
                LEFT JOIN device_booking b ON (e.factory_id,e.id)=(b.factory_id,b.step_id) AND b.active
                LEFT JOIN device p ON (b.factory_id,b.device_id)=(p.factory_id,p.id)
                LEFT JOIN process_inspection q ON (q.factory_id,q.step_id)=(e.factory_id,e.id)
                WHERE e.factory_id=? AND e.execution_id=? ORDER BY e.position
                """,factory,id));
        row.put("reservations",jdbc.queryForList("""
                SELECT r.id,l.number AS "lotNumber",s.code AS "locationCode",r.quantity::text,r.issued::text,
                    (r.quantity-r.issued-r.released)::text AS remaining
                FROM stock_reservation r JOIN stock_lot l ON (r.factory_id,r.lot_id)=(l.factory_id,l.id)
                JOIN stock_location s ON (r.factory_id,r.location_id)=(s.factory_id,s.id)
                WHERE r.factory_id=? AND r.execution_id=? ORDER BY r.id
                """,factory,id));
        row.put("issues",jdbc.queryForList("""
                SELECT i.id,l.number AS "lotNumber",i.issued::text,i.consumed::text,i.returned::text,i.version,
                   (i.issued-i.consumed-i.returned)::text AS remaining
                FROM material_issue i JOIN stock_lot l ON (i.factory_id,i.lot_id)=(l.factory_id,l.id)
                WHERE i.factory_id=? AND i.execution_id=? ORDER BY i.id
                """,factory,id));
        return row;
    }

    @Transactional
    public Receipt create(UUID factory,UUID actor,UUID work,UUID key,NewRun input,UUID request) {
        var scope=access.require(factory,actor,true,PLANNER);
        long amount=quantity(input.quantity(),false);
        return commands.once(scope,"create-execution-batch",key,List.of(work,input.version(),amount),()->{
            var row=lockWork(factory,work); version(row,input.version());
            if("CLOSED".equals(row.get("state"))||amount>number(row,"target")-number(row,"allocated")) {
                throw ApiException.conflict("WORK_CAPACITY_EXCEEDED","剩余生产额度不足或工单已关闭。");
            }
            sales.demand(factory,id(row,"bom_id"),amount,null);
            UUID run=UUID.randomUUID();
            jdbc.update("INSERT INTO execution_batch(factory_id,id,work_order_id,target) VALUES (?,?,?,?)",factory,run,work,amount);
            copySteps(factory,run,id(row,"route_id"));
            jdbc.update("UPDATE work_order SET allocated=allocated+?,version=version+1 WHERE factory_id=? AND id=?",amount,factory,work);
            return commands.audit(scope,"EXECUTION_CREATED",run,1,request,Map.of("workOrderId",work,"quantity",input.quantity()));
        });
    }

    @Transactional
    public Receipt finish(UUID factory,UUID actor,UUID run,UUID key,Finish input,UUID request) {
        var scope=access.require(factory,actor,true,OPERATOR);
        String reason=input.reason()==null?"":input.reason().trim();
        return commands.once(scope,"finish-execution-batch",key,List.of(run,input.version(),input.locationId(),reason),()->{
            var locked=lockRun(factory,run); version(locked.run(),input.version()); state(locked.run(),"RUNNING");
            requireNoPendingException(factory,run);
            var steps=jdbc.queryForList("SELECT * FROM execution_step WHERE factory_id=? AND execution_id=? ORDER BY position FOR UPDATE",factory,run);
            if(steps.stream().anyMatch(step->!"DONE".equals(step.get("state")))||hasOpenMaterial(factory,run)) {
                throw ApiException.conflict("EXECUTION_NOT_SETTLED","请先完成工序、释放剩余预留并退清未耗物料。");
            }
            for(var step:steps) requireQualityGate(factory,step);
            long output=number(steps.getLast(),"good");
            long loss=number(locked.run(),"target")-output;
            if(loss>0&&reason.isEmpty()) throw ApiException.invalid("请输入未产出数量的结算原因。");
            if(output>0) {
                var material=id(locked.work(),"material_id");
                UUID spec=jdbc.queryForList("SELECT id FROM final_spec WHERE factory_id=? AND material_id=? AND state='PUBLISHED' FOR SHARE",
                        UUID.class,factory,material).stream().findFirst().orElseThrow(()->ApiException.conflict("FINAL_SPEC_REQUIRED","成品需要已发布的终检规格。"));
                data.require("SELECT id FROM stock_location WHERE factory_id=? AND id=?",factory,input.locationId());
                UUID lot=stock.produce(factory,material,run,input.locationId(),output);
                jdbc.update("INSERT INTO final_inspection(factory_id,id,lot_id,spec_id,location_id,quantity) VALUES (?,?,?,?,?,?)",
                        factory,UUID.randomUUID(),lot,spec,input.locationId(),output);
            }
            jdbc.update("""
                    UPDATE execution_batch SET state='FINISHED',produced=?,released_quota=?,settlement_reason=?,version=version+1
                    WHERE factory_id=? AND id=?
                    """,output,loss,reason.isEmpty()?null:reason,factory,run);
            freeCapacity(factory,locked.workId(),loss);
            return commands.audit(scope,"EXECUTION_FINISHED",run,input.version()+1,request,
                    Map.of("output",Long.toString(output),"loss",Long.toString(loss),"reason",reason));
        });
    }

    @Transactional
    public Receipt cancel(UUID factory,UUID actor,UUID run,UUID key,long expected,UUID request) {
        var scope=access.require(factory,actor,true,PLANNER);
        return commands.once(scope,"cancel-execution-batch",key,List.of(run,expected),()->{
            var locked=lockRun(factory,run); version(locked.run(),expected); state(locked.run(),"PLANNED");
            if(Boolean.TRUE.equals(jdbc.queryForObject("""
                    SELECT EXISTS(SELECT 1 FROM material_issue WHERE factory_id=? AND execution_id=? AND returned<issued)
                    """,Boolean.class,factory,run))) throw ApiException.conflict("LINE_MATERIAL_REMAINS","请先退清线边物料。");
            var devices=jdbc.queryForList("""
                    SELECT DISTINCT b.device_id FROM device_booking b JOIN execution_step s ON (b.factory_id,b.step_id)=(s.factory_id,s.id)
                    WHERE b.factory_id=? AND s.execution_id=? AND b.active
                    """,UUID.class,factory,run);
            devices.stream().sorted().forEach(device->data.require("SELECT id FROM device WHERE factory_id=? AND id=? FOR UPDATE",factory,device));
            jdbc.update("""
                    UPDATE device_booking b SET active=false FROM execution_step s WHERE (b.factory_id,b.step_id)=(s.factory_id,s.id)
                        AND b.factory_id=? AND s.execution_id=? AND b.active
                    """,factory,run);
            releaseReservations(factory,run);
            long target=number(locked.run(),"target");
            UUID reworkLot=id(locked.run(),"rework_lot_id");
            if(reworkLot!=null) {
                var lot=stock.lockLot(factory,reworkLot);
                stock.changeState(factory,lot,"ISOLATED",run);
            }
            jdbc.update("UPDATE execution_batch SET state='CANCELLED',released_quota=?,version=version+1 WHERE factory_id=? AND id=?",
                    target,factory,run);
            if(reworkLot==null) freeCapacity(factory,locked.workId(),target);
            return commands.audit(scope,"EXECUTION_CANCELLED",run,expected+1,request,Map.of());
        });
    }

    LockedRun lockRun(UUID factory,UUID execution) {
        UUID work=id(data.require("SELECT work_order_id FROM execution_batch WHERE factory_id=? AND id=?",factory,execution),"work_order_id");
        var header=lockWork(factory,work);
        var run=data.require("SELECT * FROM execution_batch WHERE factory_id=? AND id=? FOR UPDATE",factory,execution);
        return new LockedRun(work,header,run);
    }

    Map<String,Object> lockWork(UUID factory,UUID work) {
        return data.require("SELECT * FROM work_order WHERE factory_id=? AND id=? FOR UPDATE",factory,work);
    }

    LockedStep lockStep(UUID factory,UUID step) {
        UUID execution=id(data.require("SELECT execution_id FROM execution_step WHERE factory_id=? AND id=?",factory,step),"execution_id");
        var run=lockRun(factory,execution);
        var row=data.require("SELECT * FROM execution_step WHERE factory_id=? AND id=? FOR UPDATE",factory,step);
        return new LockedStep(execution,run,row);
    }

    void freeCapacity(UUID factory,UUID work,long amount) {
        jdbc.update("UPDATE work_order SET allocated=allocated-?,version=version+1 WHERE factory_id=? AND id=?",amount,factory,work);
    }

    @Transactional(propagation=Propagation.MANDATORY)
    public UUID lockOutputWork(UUID factory,UUID execution) {
        return lockRun(factory,execution).workId();
    }

    @Transactional(propagation=Propagation.MANDATORY)
    public void releaseOutput(UUID factory,UUID work,UUID execution,long amount) {
        freeCapacity(factory,work,amount);
        jdbc.update("UPDATE execution_batch SET released_quota=released_quota+?,version=version+1 WHERE factory_id=? AND id=?",
                amount,factory,execution);
    }

    void requireNoPendingException(UUID factory,UUID run) {
        if(Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS(SELECT 1 FROM execution_exception WHERE factory_id=? AND execution_id=? AND state='PENDING')
                """,Boolean.class,factory,run))) {
            throw ApiException.conflict("EXECUTION_EXCEPTION_PENDING","异常结算待审批，请先撤回申请或由质量审批人退回后再复工。");
        }
    }

    void releaseReservations(UUID factory,UUID run) {
        var candidates=jdbc.queryForList("""
                SELECT id,lot_id,location_id,quantity-issued-released AS amount FROM stock_reservation
                WHERE factory_id=? AND execution_id=? AND quantity>issued+released ORDER BY lot_id,location_id,id
                """,factory,run);
        candidates.stream().map(row->id(row,"lot_id")).distinct().sorted().forEach(lot->stock.lockLot(factory,lot));
        for(var row:candidates) {
            UUID id=id(row,"id");
            long amount=number(data.require("""
                    SELECT quantity-issued-released AS amount FROM stock_reservation WHERE factory_id=? AND id=? FOR UPDATE
                    """,factory,id),"amount");
            if(amount==0) continue;
            stock.post(factory,id(row,"lot_id"),id(row,"location_id"),run,id,"RESERVATION_RELEASE",0,-amount,null);
            jdbc.update("UPDATE stock_reservation SET released=released+? WHERE factory_id=? AND id=?",amount,factory,id);
        }
    }

    boolean hasOpenMaterial(UUID factory,UUID run) {
        return Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS(SELECT 1 FROM material_issue WHERE factory_id=? AND execution_id=? AND issued>consumed+returned)
                    OR EXISTS(SELECT 1 FROM stock_reservation WHERE factory_id=? AND execution_id=? AND quantity>issued+released)
                """,Boolean.class,factory,run,factory,run));
    }

    void copySteps(UUID factory,UUID run,UUID route) {
        for(var step:jdbc.queryForList("""
                SELECT position,operation_id,setup_minutes,unit_minutes,process_spec_id
                FROM route_operation WHERE factory_id=? AND route_id=? ORDER BY position
                """,factory,route)) {
            jdbc.update("""
                    INSERT INTO execution_step(factory_id,id,execution_id,position,operation_id,setup_minutes,unit_minutes,process_spec_id)
                    VALUES (?,?,?,?,?,?,?,?)
                    """,factory,UUID.randomUUID(),run,step.get("position"),step.get("operation_id"),
                    step.get("setup_minutes"),step.get("unit_minutes"),step.get("process_spec_id"));
        }
    }

    void requireQualityGate(UUID factory,Map<String,Object> step) {
        if(step.get("process_spec_id")==null||number(step,"good")==0) return;
        if(!Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS(SELECT 1 FROM process_inspection WHERE factory_id=? AND step_id=? AND state='APPROVED' AND passed)
                """,Boolean.class,factory,id(step,"id")))) {
            throw ApiException.conflict("PROCESS_INSPECTION_REQUIRED","须先通过本道工序的过程检验。");
        }
    }

    void consumeRework(UUID factory,UUID run,LockedRun locked) {
        UUID parent=id(locked.run(),"rework_lot_id");
        long amount=number(locked.run(),"target");
        var lot=stock.lockLot(factory,parent);
        if(!"REWORK_HELD".equals(lot.state())) throw ApiException.conflict("REWORK_LOT_UNAVAILABLE","返工原批当前不可用。");
        var balances=jdbc.queryForList("""
                SELECT location_id,on_hand FROM stock_balance WHERE factory_id=? AND lot_id=? AND on_hand>0
                ORDER BY location_id FOR UPDATE
                """,factory,parent);
        if(balances.stream().mapToLong(row->number(row,"on_hand")).reduce(0,BusinessData::add)!=amount) {
            throw ApiException.conflict("REWORK_LOT_UNAVAILABLE","返工原批的在库数量已变化。");
        }
        for(var row:balances) {
            UUID location=id(row,"location_id");
            stock.post(factory,parent,location,run,location,"REWORK_INPUT",-number(row,"on_hand"),0,null);
        }
        stock.changeState(factory,lot,"REWORK_CONSUMED",run);
        jdbc.update("UPDATE execution_batch SET rework_consumed_at=statement_timestamp() WHERE factory_id=? AND id=?",factory,run);
    }

    record LockedRun(UUID workId,Map<String,Object> work,Map<String,Object> run) {}
    record LockedStep(UUID execution,LockedRun run,Map<String,Object> step) {}
    record NewRun(@Min(1) long version,@NotNull @Size(max=19) String quantity) {}
    record Finish(@Min(1) long version,@NotNull UUID locationId,@Size(max=500) String reason) {}
}
