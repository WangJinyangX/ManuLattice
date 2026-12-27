package io.manulattice.production;

import static io.manulattice.identity.IdentityTypes.Role.*;
import static io.manulattice.operations.BusinessData.*;

import io.manulattice.http.ApiException;
import io.manulattice.identity.FactoryAuthorization;
import io.manulattice.maintenance.DeviceAvailability;
import io.manulattice.operations.BusinessCommands;
import io.manulattice.operations.BusinessCommands.Receipt;
import io.manulattice.operations.BusinessData;
import jakarta.validation.constraints.*;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.time.temporal.TemporalAccessor;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
class SchedulingService {
    private static final DateTimeFormatter APPOINTMENT_TIME = new DateTimeFormatterBuilder()
            .append(DateTimeFormatter.ISO_LOCAL_DATE_TIME).optionalStart().appendOffsetId().optionalEnd()
            .toFormatter().withResolverStyle(ResolverStyle.STRICT);
    private final JdbcTemplate jdbc;
    private final BusinessData data;
    private final FactoryAuthorization access;
    private final BusinessCommands commands;
    private final ProductionRuns runs;
    private final ProductionSetup setup;
    private final MaterialFlow materials;
    private final DeviceAvailability availability;

    SchedulingService(JdbcTemplate jdbc,BusinessData data,FactoryAuthorization access,BusinessCommands commands,
                      ProductionRuns runs,ProductionSetup setup,MaterialFlow materials,DeviceAvailability availability) {
        this.jdbc=jdbc; this.data=data; this.access=access; this.commands=commands;
        this.runs=runs; this.setup=setup; this.materials=materials;
        this.availability=availability;
    }

    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public List<Candidate> candidates(UUID factory,UUID actor,UUID step) {
        access.require(factory,actor,false,PLANNER);
        var source=data.require("""
                SELECT s.*,e.target,e.state AS run_state FROM execution_step s JOIN execution_batch e ON (s.factory_id,s.execution_id)=(e.factory_id,e.id)
                WHERE s.factory_id=? AND s.id=?
                """,factory,step);
        requireRunOpen(source.get("run_state"));
        state(source,"PLANNED");
        long duration=standardMinutes(source,number(source,"target"));
        var now=now();
        var zone=setup.zone(factory);
        var date=now.atZoneSameInstant(zone).toLocalDate();
        var sequence=sequence(factory,id(source,"execution_id"),number(source,"position"));
        var result=new ArrayList<Candidate>();
        var devices=jdbc.queryForList("""
                SELECT d.id,d.code FROM device d JOIN device_capability c ON (d.factory_id,d.id)=(c.factory_id,c.device_id)
                WHERE d.factory_id=? AND c.operation_id=? AND d.enabled ORDER BY d.code,d.id
                """,factory,id(source,"operation_id"));
        for(var device:devices) {
            UUID id=id(device,"id");
            var windows=new ArrayList<>(windows(factory,id,step));
            availability.intervals(factory,id,now.plusDays(15)).forEach(interval->windows.add(new Window(interval.start(),interval.end())));
            windows.sort(Comparator.comparing(Window::start));
            var shifts=shifts(factory,id);
            for(int day=0;day<14;day++) {
                var local=date.plusDays(day);
                for(var shift:shifts) {
                    if(shift.weekday()!=local.getDayOfWeek().getValue()) continue;
                    var start=max(now,local.atTime(shift.start()).atZone(zone).toOffsetDateTime());
                    if(sequence.previous()!=null) start=max(start,sequence.previous());
                    var limit=local.atTime(shift.end()).atZone(zone).toOffsetDateTime();
                    if(sequence.following()!=null&&sequence.following().isBefore(limit)) limit=sequence.following();
                    for(var window:windows) {
                        if(window.start().isBefore(start.plusMinutes(duration))&&window.end().isAfter(start)) start=window.end();
                    }
                    var end=start.plusMinutes(duration);
                    if(!end.isAfter(limit)) result.add(new Candidate(id,(String)device.get("code"),start,end));
                }
            }
        }
        return result.stream().sorted(Comparator.comparing(Candidate::start).thenComparing(Candidate::deviceCode)).limit(20).toList();
    }

    @Transactional
    public Receipt book(UUID factory,UUID actor,UUID step,UUID key,Booking input,UUID request) {
        var scope=access.require(factory,actor,true,PLANNER);
        var zone=setup.zone(factory);
        var start=bookingTime(input.start(),zone);
        var end=bookingTime(input.end(),zone);
        if(!end.isAfter(start)) throw ApiException.invalid("预约结束时间须晚于开始时间。");
        return commands.once(scope,"confirm-device-booking",key,List.of(step,input.version(),input.deviceId(),start,end),()->{
            var locked=runs.lockStep(factory,step); state(locked.step(),"PLANNED"); version(locked.step(),input.version());
            requireRunOpen(locked.run().run().get("state"));
            var existing=activeBooking(factory,step);
            UUID device=input.deviceId();
            var devices=existing==null?List.of(device):List.of(id(existing,"device_id"),device).stream().distinct().sorted().toList();
            devices.forEach(id->lockDevice(factory,id));
            requireEnabled(factory,device);
            if(!Boolean.TRUE.equals(jdbc.queryForObject("""
                    SELECT EXISTS(SELECT 1 FROM device_capability WHERE factory_id=? AND device_id=? AND operation_id=?)
                    """,Boolean.class,factory,device,id(locked.step(),"operation_id")))) {
                throw ApiException.conflict("DEVICE_CAPABILITY_MISMATCH","设备不具备该工序能力。");
            }
            var now=now();
            var date=now.atZoneSameInstant(zone).toLocalDate();
            var day=start.atZoneSameInstant(zone).toLocalDate();
            if(day.isBefore(date)||!day.isBefore(date.plusDays(14))||!end.isAfter(now)
                    ||Duration.between(start,end).toMinutes()<standardMinutes(locked.step(),number(locked.run().run(),"target"))
                    ||shifts(factory,device).stream().noneMatch(shift->ProductionSetup.contains(shift,start,end,zone))) {
                throw ApiException.conflict("OUTSIDE_SHIFT","预约须落在未来 14 日内的同一有效班次并满足标准工时。");
            }
            var order=sequence(factory,locked.execution(),number(locked.step(),"position"));
            if((order.previous()!=null&&start.isBefore(order.previous()))||(order.following()!=null&&end.isAfter(order.following()))) {
                throw ApiException.conflict("STEP_SEQUENCE_CONFLICT","预约与前后工序时间冲突。");
            }
            if(windows(factory,device,step).stream().anyMatch(window->window.start().isBefore(end)&&window.end().isAfter(start))) {
                throw ApiException.conflict("DEVICE_BOOKING_OVERLAP","设备预约时间重叠。");
            }
            availability.requireBookable(factory,device,start,end);
            UUID id=UUID.randomUUID();
            if(existing!=null) jdbc.update("UPDATE device_booking SET active=false WHERE factory_id=? AND id=?",factory,id(existing,"id"));
            jdbc.update("INSERT INTO device_booking(factory_id,id,step_id,device_id,starts_at,ends_at) VALUES (?,?,?,?,?,?)",
                    factory,id,step,device,start,end);
            if(existing!=null) jdbc.update("UPDATE device_booking SET replaced_by=? WHERE factory_id=? AND id=?",id,factory,id(existing,"id"));
            jdbc.update("UPDATE execution_step SET version=version+1 WHERE factory_id=? AND id=?",factory,step);
            return commands.audit(scope,"DEVICE_BOOKED",step,input.version()+1,request,Map.of("bookingId",id,"deviceId",device));
        });
    }

    private static OffsetDateTime bookingTime(String value, ZoneId zone) {
        TemporalAccessor parsed;
        try {
            parsed=APPOINTMENT_TIME.parseBest(value,OffsetDateTime::from,LocalDateTime::from);
        } catch (DateTimeParseException invalid) {
            throw ApiException.invalid("请选择有效的预约日期与时间。");
        }
        if (parsed instanceof OffsetDateTime explicit) return explicit.withOffsetSameInstant(ZoneOffset.UTC);
        var local=LocalDateTime.from(parsed);
        var offsets=zone.getRules().getValidOffsets(local);
        if (offsets.size()!=1) throw ApiException.invalid("该工厂时间处于时区切换区间，请选择系统建议时段。");
        return local.atOffset(offsets.getFirst()).withOffsetSameInstant(ZoneOffset.UTC);
    }

    @Transactional
    public Receipt cancel(UUID factory,UUID actor,UUID step,UUID key,long expected,UUID request) {
        var scope=access.require(factory,actor,true,PLANNER);
        return commands.once(scope,"cancel-device-booking",key,List.of(step,expected),()->{
            var locked=runs.lockStep(factory,step); state(locked.step(),"PLANNED"); version(locked.step(),expected);
            requireRunOpen(locked.run().run().get("state"));
            var booking=requireBooking(factory,step);
            lockDevice(factory,id(booking,"device_id"));
            jdbc.update("UPDATE device_booking SET active=false WHERE factory_id=? AND id=?",factory,id(booking,"id"));
            jdbc.update("UPDATE execution_step SET version=version+1 WHERE factory_id=? AND id=?",factory,step);
            return commands.audit(scope,"DEVICE_BOOKING_CANCELLED",step,expected+1,request,Map.of("bookingId",id(booking,"id")));
        });
    }

    @Transactional
    public Receipt start(UUID factory,UUID actor,UUID step,UUID key,long expected,UUID request) {
        var scope=access.require(factory,actor,true,OPERATOR);
        return commands.once(scope,"start-production-step",key,List.of(step,expected),()->{
            var locked=runs.lockStep(factory,step); state(locked.step(),"PLANNED"); version(locked.step(),expected);
            requireRunOpen(locked.run().run().get("state"));
            runs.requireNoPendingException(factory,locked.execution());
            var booking=requireBooking(factory,step);
            UUID device=id(booking,"device_id");
            lockDevice(factory,device); requireEnabled(factory,device);
            var now=now();
            availability.requireWorking(factory,device,now);
            if(now.isBefore(at(booking,"starts_at"))||!now.isBefore(at(booking,"ends_at"))) {
                throw ApiException.conflict("BOOKING_WINDOW_CLOSED","当前时间不在有效设备预约区间。");
            }
            if(Boolean.TRUE.equals(jdbc.queryForObject("""
                    SELECT EXISTS(SELECT 1 FROM execution_step WHERE factory_id=? AND actual_device_id=? AND state='RUNNING')
                    """,Boolean.class,factory,device))) throw ApiException.conflict("DEVICE_BUSY","设备正在执行另一道工序。");
            long position=number(locked.step(),"position");
            long input;
            if(position==1) {
                input=number(locked.run().run(),"target");
                if(locked.run().run().get("rework_lot_id")==null) {
                    materials.requireReady(factory,locked.execution(),id(locked.run().work(),"bom_id"),input);
                } else runs.consumeRework(factory,locked.execution(),locked.run());
                jdbc.update("UPDATE execution_batch SET state='RUNNING',version=version+1 WHERE factory_id=? AND id=?",factory,locked.execution());
                jdbc.update("UPDATE work_order SET state='RUNNING',version=version+1 WHERE factory_id=? AND id=? AND state='RELEASED'",
                        factory,locked.run().workId());
            } else {
                var previous=data.require("SELECT id,state,good,process_spec_id FROM execution_step WHERE factory_id=? AND execution_id=? AND position=?",
                        factory,locked.execution(),position-1);
                state(previous,"DONE");
                runs.requireQualityGate(factory,previous);
                input=number(previous,"good");
            }
            jdbc.update("""
                    UPDATE execution_step SET state='RUNNING',input=?,actual_device_id=?,started_at=?,version=version+1
                    WHERE factory_id=? AND id=?
                    """,input,device,now,factory,step);
            return commands.audit(scope,"STEP_STARTED",step,expected+1,request,Map.of("deviceId",device,"input",Long.toString(input)));
        });
    }

    @Transactional
    public Receipt report(UUID factory,UUID actor,UUID step,UUID key,Report input,UUID request) {
        var scope=access.require(factory,actor,true,OPERATOR);
        long good=quantity(input.good(),true),bad=quantity(input.bad(),true);
        if(add(good,bad)==0) throw ApiException.invalid("报工须记录好品或废品。");
        return commands.once(scope,"report-production-step",key,List.of(step,input.version(),good,bad),()->{
            var locked=runs.lockStep(factory,step); state(locked.step(),"RUNNING"); version(locked.step(),input.version());
            runs.requireNoPendingException(factory,locked.execution());
            lockDevice(factory,id(locked.step(),"actual_device_id"));
            availability.requireWorking(factory,id(locked.step(),"actual_device_id"),now());
            long cumulative=add(add(number(locked.step(),"good"),good),add(number(locked.step(),"bad"),bad));
            if(cumulative>number(locked.step(),"input")) throw ApiException.conflict("REPORT_EXCEEDS_INPUT","报工数超过工序允许接收量。");
            if(number(locked.step(),"position")==1&&locked.run().run().get("rework_lot_id")==null
                    &&cumulative>materials.supportedInput(factory,locked.execution(),id(locked.run().work(),"bom_id"))) {
                throw ApiException.conflict("REPORT_EXCEEDS_CONSUMPTION","累计实耗不足以支撑此次报工。");
            }
            var report=UUID.randomUUID();
            jdbc.update("INSERT INTO operation_report(factory_id,id,step_id,good,bad) VALUES (?,?,?,?,?)",factory,report,step,good,bad);
            jdbc.update("UPDATE execution_step SET good=good+?,bad=bad+?,version=version+1 WHERE factory_id=? AND id=?",good,bad,factory,step);
            return commands.audit(scope,"STEP_REPORTED",step,input.version()+1,request,Map.of("reportId",report,"good",input.good(),"bad",input.bad()));
        });
    }

    @Transactional
    public Receipt complete(UUID factory,UUID actor,UUID step,UUID key,long expected,String reason,UUID request) {
        var scope=access.require(factory,actor,true,OPERATOR);
        String description=reason==null?"":reason.trim();
        return commands.once(scope,"complete-production-step",key,List.of(step,expected,description),()->{
            var locked=runs.lockStep(factory,step); state(locked.step(),"RUNNING"); version(locked.step(),expected);
            runs.requireNoPendingException(factory,locked.execution());
            lockDevice(factory,id(locked.step(),"actual_device_id"));
            availability.requireWorking(factory,id(locked.step(),"actual_device_id"),now());
            long difference=number(locked.step(),"input")-number(locked.step(),"good")-number(locked.step(),"bad");
            if(difference>0&&description.isEmpty()) throw ApiException.invalid("请输入未加工或损失原因。");
            jdbc.update("UPDATE execution_step SET state='DONE',finished_at=statement_timestamp(),discrepancy_reason=?,version=version+1 WHERE factory_id=? AND id=?",
                    description.isEmpty()?null:description,factory,step);
            long good=number(locked.step(),"good");
            if(locked.step().get("process_spec_id")!=null&&good>0) {
                jdbc.update("INSERT INTO process_inspection(factory_id,id,step_id,quantity) VALUES (?,?,?,?)",
                        factory,UUID.randomUUID(),step,good);
            }
            return commands.audit(scope,"STEP_COMPLETED",step,expected+1,request,Map.of("difference",Long.toString(difference),"reason",description));
        });
    }

    private Sequence sequence(UUID factory,UUID execution,long position) {
        var row=data.require("""
                SELECT max(CASE WHEN s.position<? THEN CASE WHEN s.state='DONE' THEN s.finished_at ELSE b.ends_at END END) AS previous,
                       min(CASE WHEN s.position>? AND s.state<>'DONE' THEN b.starts_at END) AS following
                FROM execution_step s LEFT JOIN device_booking b ON (s.factory_id,s.id)=(b.factory_id,b.step_id) AND b.active
                WHERE s.factory_id=? AND s.execution_id=?
                """,position,position,factory,execution);
        return new Sequence(at(row,"previous"),at(row,"following"));
    }

    private List<Window> windows(UUID factory,UUID device,UUID exceptStep) {
        return jdbc.query("""
                SELECT b.starts_at,b.ends_at FROM device_booking b JOIN execution_step s ON (b.factory_id,b.step_id)=(s.factory_id,s.id)
                WHERE b.factory_id=? AND b.device_id=? AND b.step_id<>? AND b.active AND s.state<>'DONE'
                ORDER BY b.starts_at,b.ends_at
                """,(row,index)->new Window(row.getObject(1,OffsetDateTime.class),row.getObject(2,OffsetDateTime.class)),factory,device,exceptStep);
    }

    private List<ProductionSetup.Shift> shifts(UUID factory,UUID device) {
        return jdbc.query("SELECT weekday,start_time,end_time FROM device_shift WHERE factory_id=? AND device_id=? ORDER BY weekday,start_time",
                (row,index)->new ProductionSetup.Shift(row.getInt(1),row.getObject(2,java.time.LocalTime.class),
                        row.getObject(3,java.time.LocalTime.class)),factory,device);
    }

    private Map<String,Object> activeBooking(UUID factory,UUID step) {
        return jdbc.queryForList("SELECT id,device_id,starts_at,ends_at FROM device_booking WHERE factory_id=? AND step_id=? AND active",factory,step)
                .stream().findFirst().orElse(null);
    }

    private Map<String,Object> requireBooking(UUID factory,UUID step) {
        var row=activeBooking(factory,step);
        if(row==null) throw ApiException.conflict("BOOKING_REQUIRED","该工序没有有效设备预约。");
        return row;
    }

    private void lockDevice(UUID factory,UUID device) {
        availability.lock(factory,device);
    }

    private void requireEnabled(UUID factory,UUID device) {
        if(!Boolean.TRUE.equals(jdbc.queryForObject("SELECT enabled FROM device WHERE factory_id=? AND id=?",Boolean.class,factory,device))) {
            throw ApiException.conflict("DEVICE_DISABLED","设备已停用。");
        }
    }

    private OffsetDateTime now() {
        return availability.now();
    }

    private static OffsetDateTime at(Map<String,Object> row,String key) {
        var value=(Timestamp)row.get(key);
        return value==null?null:value.toInstant().atOffset(ZoneOffset.UTC);
    }

    private static OffsetDateTime max(OffsetDateTime a,OffsetDateTime b) { return a.isBefore(b)?b:a; }

    private static long standardMinutes(Map<String,Object> step,long target) {
        long duration=add(number(step,"setup_minutes"),OrderFulfillment.multiply(target,number(step,"unit_minutes")));
        if(duration>14L*24*60) throw ApiException.conflict("DURATION_EXCEEDS_HORIZON","工序标准工时超出排产窗口。");
        return duration;
    }

    private static void requireRunOpen(Object state) {
        if(!List.of("PLANNED","RUNNING").contains(state)) {
            throw ApiException.conflict("EXECUTION_NOT_OPEN","执行批当前不可排产或开工。");
        }
    }

    record Booking(@Min(1) long version,@NotNull UUID deviceId,
                   @NotBlank @Size(max=40) String start,@NotBlank @Size(max=40) String end) {}
    record Report(@Min(1) long version,@NotNull @Size(max=19) String good,@NotNull @Size(max=19) String bad) {}
    record Candidate(UUID deviceId,String deviceCode,OffsetDateTime start,OffsetDateTime end) {}
    private record Window(OffsetDateTime start,OffsetDateTime end) {}
    private record Sequence(OffsetDateTime previous,OffsetDateTime following) {}
}
