package io.manulattice.investigation;

import static io.manulattice.identity.IdentityTypes.Role.*;
import static io.manulattice.investigation.InvestigationTypes.*;
import static io.manulattice.operations.BusinessData.*;

import io.manulattice.identity.FactoryAuthorization;
import io.manulattice.identity.FactoryAuthorization.Scope;
import io.manulattice.operations.BusinessData;
import io.manulattice.production.ManufacturingTrace;
import io.manulattice.production.OrderFulfillment;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.sql.Date;
import java.sql.Timestamp;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

@Component
class InvestigationEvidence {
    private static final int MAX_SOURCES=30;
    private static final int MAX_BYTES=24*1024;
    private final JdbcTemplate jdbc;
    private final FactoryAuthorization access;
    private final BusinessData data;
    private final ManufacturingTrace trace;
    private final OrderFulfillment orders;
    private final ObjectMapper json;

    InvestigationEvidence(JdbcTemplate jdbc,FactoryAuthorization access,BusinessData data,
                          ManufacturingTrace trace,OrderFulfillment orders,ObjectMapper json) {
        this.jdbc=jdbc;this.access=access;this.data=data;this.trace=trace;this.orders=orders;this.json=json;
    }

    Scope authorize(UUID factory,UUID actor,Scenario scenario,boolean lock) {
        return switch(scenario) {
            case QUALITY -> access.require(factory,actor,lock,QUALITY_INSPECTOR,QUALITY_APPROVER,INVESTIGATOR);
            case DELIVERY -> access.require(factory,actor,lock,PLANNER);
        };
    }

    Snapshot build(Scope scope,Scenario scenario,UUID id) {
        var now=jdbc.queryForObject("SELECT transaction_timestamp()",(row,index)->row.getObject(1,OffsetDateTime.class));
        var bundle=new Bundle(scenario,now);
        switch(scenario) {
            case QUALITY -> quality(scope,id,bundle);
            case DELIVERY -> delivery(scope,id,bundle);
        }
        return bundle.finish();
    }

    private void quality(Scope scope,UUID target,Bundle bundle) {
        UUID factory=scope.factory();
        var graph=trace.query(factory,scope.actor(),ManufacturingTrace.Target.lot,target,true,0,100);
        @SuppressWarnings("unchecked")
        var nodes=(List<Map<String,Object>>)graph.get("nodes");
        var lot=nodes.stream().filter(row->target.equals(row.get("id"))).findFirst().orElseGet(()->data.require("""
                SELECT l.id,l.number,l.version,l.state,m.unit,
                    (SELECT coalesce(sum(b.on_hand),0) FROM stock_balance b WHERE (b.factory_id,b.lot_id)=(l.factory_id,l.id)) AS quantity
                FROM stock_lot l JOIN material m ON (l.factory_id,l.material_id)=(m.factory_id,m.id)
                WHERE l.factory_id=? AND l.id=?
                """,factory,target));
        String base="/trace/lot/";
        String root=bundle.add(target,lot.get("version"),"批次 %s；状态 %s；当前在库 %s %s。"
                .formatted(lot.get("number"),lot.get("state"),lot.get("quantity"),lot.get("unit")),base+target);
        bundle.fact("lot-status","调查批次 %s，状态 %s，当前在库 %s %s。"
                .formatted(lot.get("number"),lot.get("state"),lot.get("quantity"),lot.get("unit")),root);
        boolean more=Boolean.TRUE.equals(graph.get("hasMore"));
        bundle.truncated=more;
        if(!more) {
            var output=sum(nodes,"producedQuantity",node->"lot".equals(node.get("kind"))&&!"REWORK_CONSUMED".equals(node.get("state")));
            var shipped=sum(nodes,"quantity",node->"shipmentLine".equals(node.get("kind")));
            var held=sum(nodes,"quantity",node->"ISOLATED".equals(node.get("state")));
            bundle.fact("impact","沿实际投入与产出正查，相关成品 %s，已发货 %s，追溯范围内隔离在库 %s。"
                    .formatted(output,shipped,held),root);
        } else {
            bundle.fact("impact-incomplete","追溯涉及超过 100 个对象，当前证据不足以给出完整影响数量。",root);
        }
        for(var node:nodes) {
            var type=(String)node.get("kind");
            var id=id(node,"id");
            if(id.equals(target)) continue;
            switch(type) {
                case "lot" -> bundle.add(id,node.get("version"),"关联批次 %s；状态 %s；在库 %s %s；成品产出 %s。"
                        .formatted(node.get("number"),node.get("state"),node.get("quantity"),node.get("unit"),
                                node.getOrDefault("producedQuantity",null)==null?"无":node.get("producedQuantity")),base+id);
                case "shipmentLine" -> {
                    var reference=bundle.add(id,"1","发货 %s；明细数量 %s %s。"
                            .formatted(node.get("number"),node.get("quantity"),node.get("unit")),"/trace/shipment/"+node.get("relatedId")+"?forward=false");
                    bundle.fact("shipment-"+id,"发货 %s 包含相关产品 %s %s。"
                            .formatted(node.get("number"),node.get("quantity"),node.get("unit")),reference);
                }
                case "execution" -> bundle.add(id,node.get("version"),"执行批 %s；状态 %s；实际产出 %s。"
                        .formatted(node.get("number"),node.get("state"),node.get("quantity")),"/trace/execution/"+id);
                default -> { }
            }
        }
        if(scope.roles().contains(QUALITY_INSPECTOR)||scope.roles().contains(QUALITY_APPROVER)) {
            collectQuality(factory,target,bundle);
        }
    }

    private void collectQuality(UUID factory,UUID lot,Bundle bundle) {
        var inspections=jdbc.queryForList("""
                SELECT i.id,i.number,i.version,i.state,i.evidence,s.revision FROM stock_lot l
                JOIN incoming_inspection i ON (l.factory_id,l.receipt_line_id)=(i.factory_id,i.receipt_line_id)
                JOIN inspection_spec s ON (i.factory_id,i.spec_id)=(s.factory_id,s.id)
                WHERE l.factory_id=? AND l.id=? AND i.state='APPROVED'
                UNION ALL SELECT i.id,i.number,i.version,i.state,i.evidence,s.revision FROM final_inspection i
                JOIN final_spec s ON (i.factory_id,i.spec_id)=(s.factory_id,s.id)
                WHERE i.factory_id=? AND i.lot_id=? AND i.state IN ('APPROVED','SCRAP_PENDING','SCRAPPED')
                """,factory,lot,factory,lot);
        for(var inspection:inspections) {
            UUID id=id(inspection,"id");
            boolean incoming=inspection.get("number").toString().startsWith("IQC-");
            String version="检验 "+inspection.get("number")+" 采用规格版本 "+inspection.get("revision")+"。";
            String reference=bundle.add(id,inspection.get("version"),version+" 记录摘录："+clip((String)inspection.get("evidence"),480),
                    incoming?"/inspections/"+id:"/lot-quality/"+lot);
            bundle.fact("quality-spec",version,reference);
        }
        var dispositions=jdbc.queryForList("""
                SELECT id,version,kind,quantity,passed FROM lot_disposition WHERE factory_id=? AND lot_id=?
                  AND state='APPROVED' ORDER BY decided_at DESC,id LIMIT 11
                """,factory,lot);
        if(dispositions.size()>10) bundle.truncated=true;
        dispositions.stream().limit(10).forEach(row->bundle.add(id(row,"id"),row.get("version"),
                "已批准处置 %s；数量 %s；复检判定 %s。".formatted(row.get("kind"),row.get("quantity"),row.get("passed")),"/lot-quality/"+lot));
        var files=jdbc.queryForList("""
                SELECT a.id,a.correction_id,a.sha256,c.version,substr(p.content,1,2048) AS excerpt
                FROM supplier_correction c JOIN correction_attachment a ON (c.factory_id,c.id)=(a.factory_id,a.correction_id)
                JOIN correction_attachment_payload p ON (a.factory_id,a.id)=(p.factory_id,p.attachment_id)
                WHERE c.factory_id=? AND c.lot_id=? AND c.state<>'DRAFT' AND a.allow_model AND a.content_type='text/plain'
                ORDER BY a.id LIMIT 11
                """,factory,lot);
        if(files.size()>10) bundle.truncated=true;
        var attachmentRefs=new ArrayList<String>();
        files.stream().limit(10).forEach(row->{
            UUID id=id(row,"id");
            var source=bundle.add(id,row.get("version")+":"+row.get("sha256"),
                    clip(new String((byte[])row.get("excerpt"),StandardCharsets.UTF_8),480),
                    "/supplier-corrections/"+row.get("correction_id")+"/attachments/"+id);
            if(source!=null) attachmentRefs.add(source);
        });
        if(!attachmentRefs.isEmpty()) {
            bundle.fact("authorized-attachments","有 "+attachmentRefs.size()+" 份获准用于本次调查的整改 TXT 摘录。",
                    attachmentRefs.toArray(String[]::new));
        }
    }

    private void delivery(Scope scope,UUID id,Bundle bundle) {
        UUID factory=scope.factory();
        var line=orders.deliveryLine(factory,id);
        String path="/sales-orders/"+line.get("order_id");
        boolean closed="0".equals(line.get("pending"));
        var due=((Date)line.get("due_date")).toLocalDate();
        var today=bundle.now.atZoneSameInstant(ZoneId.of((String)line.get("time_zone"))).toLocalDate();
        String timing=line.get("closeReason")!=null?"短交关闭，未履约 "+line.get("shortfall")
                :closed?"已结清":"DRAFT".equals(line.get("state"))?"尚未确认"
                :due.isBefore(today)?"已经超过承诺日":"尚未超过承诺日";
        String description="订单 %s；成品 %s；承诺日期 %s；已发 %s；待发 %s；本行放行可用 %s；成品待终检 %s；成品隔离 %s；%s。"
                .formatted(line.get("number"),line.get("materialCode"),due,line.get("shipped"),line.get("pending"),
                        line.get("available"),line.get("awaiting"),line.get("isolated"),timing);
        String order=bundle.add(id,line.get("version")+":"+line.get("order_version"),description,path);
        bundle.fact("delivery-state",description,order);
        UUID work=id(line,"workId");
        UUID bom=id(line,"bomId");
        if(closed||bom==null) return;
        long unallocated=Long.parseLong((String)line.get("unallocated"));
        var demand=new ArrayList<Map<String,Object>>();
        if(unallocated>0) demand.addAll(orders.demand(factory,bom,unallocated,null));
        List<Map<String,Object>> executions=work==null?List.of():jdbc.queryForList("""
                SELECT id,number,version,target,state,rework_lot_id FROM execution_batch
                WHERE factory_id=? AND work_order_id=? AND state IN ('PLANNED','RUNNING') ORDER BY number,id LIMIT 31
                """,factory,work);
        if(executions.size()>30) bundle.truncated=true;
        var visible=executions.stream().limit(30).toList();
        for(var execution:visible) {
            if(execution.get("rework_lot_id")==null) {
                demand.addAll(orders.demand(factory,bom,number(execution,"target"),id(execution,"id")));
            }
        }
        needs(bundle,path,bom,demand,executions.size()>30?"已核查部分的":"本订单行的");
        for(var execution:visible) {
            UUID run=id(execution,"id");
            String executionPath="/trace/execution/"+run;
            var bookings=jdbc.queryForList("""
                    SELECT s.id,s.version,s.position,s.state,b.id AS booking_id,b.starts_at,b.ends_at,device.code,
                        stop.id AS downtime_id,stop.version AS downtime_version,stop.kind
                    FROM execution_step s LEFT JOIN device_booking b ON (s.factory_id,s.id)=(b.factory_id,b.step_id) AND b.active
                    LEFT JOIN device ON (b.factory_id,b.device_id)=(device.factory_id,device.id)
                    LEFT JOIN device_downtime stop ON (b.factory_id,b.device_id)=(stop.factory_id,stop.device_id)
                      AND (stop.ends_at IS NULL OR stop.ends_at>greatest(b.starts_at,transaction_timestamp()))
                      AND (stop.starts_at<b.ends_at OR s.state='RUNNING' AND stop.ends_at IS NULL)
                    WHERE s.factory_id=? AND s.execution_id=? AND s.state IN ('PLANNED','RUNNING')
                    ORDER BY s.position,stop.starts_at,stop.id LIMIT 31
                    """,factory,run);
            if(bookings.size()>30) bundle.truncated=true;
            for(var booking:bookings.stream().limit(30).toList()) {
                UUID step=id(booking,"id");
                UUID downtime=id(booking,"downtime_id");
                String bookingText=booking.get("booking_id")==null?"未预约"
                        :"设备 %s；预约 %s 至 %s".formatted(booking.get("code"),utc(booking,"starts_at"),utc(booking,"ends_at"));
                String text="%s 第 %s 道工序，%s。".formatted(execution.get("number"),booking.get("position"),bookingText);
                var source=bundle.add(step,booking.get("version"),text,executionPath);
                if(downtime!=null) {
                    String kind="ACTUAL".equals(booking.get("kind"))?"实际停机":"计划停机";
                    String detail="%s 设备 %s 的预约或在制受%s影响。".formatted(execution.get("number"),booking.get("code"),kind);
                    var stop=bundle.add(downtime,booking.get("downtime_version"),detail,"/maintenance/downtime/"+downtime+"/impact");
                    bundle.fact("downtime-"+step+"-"+downtime,detail,source,stop);
                }
            }
        }
    }

    private void needs(Bundle bundle,String path,UUID bom,List<Map<String,Object>> parts,String context) {
        // Reservations and consumption belong to one run, but available stock is shared by the whole line.
        var grouped=parts.stream().collect(Collectors.groupingBy(
                row->id(row,"materialId"),LinkedHashMap::new,Collectors.toList()));
        for(var entry:grouped.entrySet()) {
            UUID material=entry.getKey();
            var part=entry.getValue().getFirst();
            var need=entry.getValue().stream().map(row->new BigInteger((String)row.get("remaining")))
                    .reduce(BigInteger.ZERO,BigInteger::add);
            String figure=need.subtract(new BigInteger((String)part.get("available"))).max(BigInteger.ZERO).toString();
            String text="%s原料 %s：未分配额度和在途生产扣除消耗、线边可用量和预留后尚需 %s %s，放行可用 %s %s，缺料 %s %s，未收采购 %s %s。"
                    .formatted(context,part.get("code"),need,part.get("unit"),part.get("available"),part.get("unit"),
                            figure,part.get("unit"),part.get("inbound"),part.get("unit"));
            var source=bundle.add("material-"+material+"-"+context,bom.toString(),text,path);
            if(!"0".equals(figure)) bundle.fact("shortage-"+material+"-"+context,text,source);
        }
    }

    private static String utc(Map<String,Object> row,String key) { return ((Timestamp)row.get(key)).toInstant().toString(); }

    private static String clip(String value,int max) {
        if(value==null) return "";
        return value.codePoints().limit(max).collect(StringBuilder::new,StringBuilder::appendCodePoint,StringBuilder::append).toString();
    }

    private static String sum(List<Map<String,Object>> rows,String key,java.util.function.Predicate<Map<String,Object>> keep) {
        var totals=new java.util.TreeMap<String,BigInteger>();
        for(var row:rows) {
            if(keep.test(row)&&row.get(key)!=null) {
                totals.merge((String)row.get("unit"),new BigInteger(row.get(key).toString()),BigInteger::add);
            }
        }
        return totals.isEmpty()?"0":totals.entrySet().stream().map(entry->entry.getValue()+" "+entry.getKey())
                .collect(Collectors.joining("、"));
    }

    private final class Bundle {
        private final Scenario scenario;
        private final OffsetDateTime now;
        private final List<Source> sources=new ArrayList<>();
        private final List<Fact> facts=new ArrayList<>();
        private boolean truncated;
        Bundle(Scenario scenario,OffsetDateTime now) { this.scenario=scenario;this.now=now; }

        String add(UUID id,Object version,String excerpt,String path) { return add(id.toString(),version,excerpt,path); }

        String add(String id,Object version,String excerpt,String path) {
            if(sources.stream().anyMatch(source->source.sourceId().equals(id))) return id;
            if(sources.size()==MAX_SOURCES) {
                truncated=true;
                return null;
            }
            sources.add(new Source(id,version.toString(),excerpt,path));
            if(json.writeValueAsBytes(input()).length>MAX_BYTES) {
                sources.removeLast();
                truncated=true;
                return null;
            }
            return id;
        }

        void fact(String id,String text,String... refs) {
            if(java.util.Arrays.stream(refs).anyMatch(java.util.Objects::isNull)) return;
            if(facts.size()==30) {
                truncated=true;
                return;
            }
            facts.add(new Fact(id,text,List.of(refs)));
            if(json.writeValueAsBytes(input()).length>MAX_BYTES) {
                facts.removeLast();
                truncated=true;
            }
        }

        Input input() { return new Input(scenario,truncated,sources.stream().map(
                source->new Evidence(source.sourceId(),source.version(),source.excerpt())).toList(),List.copyOf(facts)); }
        Snapshot finish() { return new Snapshot(now,input(),List.copyOf(sources)); }
    }
}
