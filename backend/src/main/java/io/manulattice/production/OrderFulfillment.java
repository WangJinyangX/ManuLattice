package io.manulattice.production;

import static io.manulattice.identity.IdentityTypes.Role.*;
import static io.manulattice.operations.BusinessData.*;

import io.manulattice.http.ApiException;
import io.manulattice.identity.FactoryAuthorization;
import io.manulattice.inventory.ledger.StockLedger;
import io.manulattice.operations.BusinessCommands;
import io.manulattice.operations.BusinessCommands.Receipt;
import io.manulattice.operations.BusinessData;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class OrderFulfillment {
    private final JdbcTemplate jdbc;
    private final BusinessData data;
    private final FactoryAuthorization access;
    private final BusinessCommands commands;
    private final StockLedger stock;

    OrderFulfillment(JdbcTemplate jdbc, BusinessData data, FactoryAuthorization access, BusinessCommands commands, StockLedger stock) {
        this.jdbc=jdbc; this.data=data; this.access=access; this.commands=commands; this.stock=stock;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public List<Map<String,Object>> orders(UUID factory, UUID actor, String number, int offset,int size) {
        access.require(factory,actor,false,SALES,PLANNER,PURCHASER,WAREHOUSE);
        return jdbc.queryForList("""
                SELECT s.id,s.number,s.state,s.version,s.due_date AS "dueDate",c.name AS "customerName"
                FROM sales_order s JOIN customer c ON (s.factory_id,s.customer_id)=(c.factory_id,c.id)
                WHERE s.factory_id=? AND (?::text IS NULL OR s.number=?) ORDER BY s.created_at DESC,s.id LIMIT ? OFFSET ?
                """,factory,number,number,size,offset);
    }

    // 完工待验和隔离成品仍占工单额度，只有已结算的损失才释放补产需求。
    private static final String SALES_LINE_FIELDS = """
            l.id,l.material_id AS "materialId",m.code AS "materialCode",l.quantity::text,l.shipped::text,
                l.version,l.bom_id AS "bomId",b.revision AS "bomRevision",l.close_reason AS "closeReason",
                l.demand_at AS "demandAt",w.id AS "workId",
                (CASE WHEN l.close_reason IS NULL THEN l.quantity-l.shipped ELSE 0 END)::text AS pending,
                (CASE WHEN l.close_reason IS NOT NULL THEN l.quantity-l.shipped ELSE 0 END)::text AS shortfall,
                (CASE WHEN l.close_reason IS NULL AND l.shipped<l.quantity THEN l.quantity-coalesce(w.allocated,0) ELSE 0 END)::text AS unallocated,
                stock.available,stock.awaiting,stock.isolated
            FROM sales_line l JOIN material m ON (l.factory_id,l.material_id)=(m.factory_id,m.id)
            LEFT JOIN bill_of_materials b ON (l.factory_id,l.bom_id)=(b.factory_id,b.id)
            LEFT JOIN work_order w ON (l.factory_id,l.id)=(w.factory_id,w.sales_line_id)
            CROSS JOIN LATERAL (
                SELECT coalesce(sum(s.on_hand-s.reserved) FILTER (WHERE lot.state='RELEASED'),0)::text AS available,
                       coalesce(sum(s.on_hand) FILTER (WHERE lot.state='PENDING_INSPECTION'),0)::text AS awaiting,
                       coalesce(sum(s.on_hand) FILTER (WHERE lot.state='ISOLATED'),0)::text AS isolated
                FROM execution_batch e JOIN stock_lot lot ON (e.factory_id,e.id)=(lot.factory_id,lot.execution_id)
                JOIN stock_balance s ON (lot.factory_id,lot.id)=(s.factory_id,s.lot_id)
                WHERE e.factory_id=l.factory_id AND e.work_order_id=w.id
            ) stock
            """;

    public Map<String,Object> deliveryLine(UUID factory, UUID line) {
        return data.require("""
                SELECT l.order_id,o.number,o.due_date,o.state,o.version AS order_version,f.time_zone,
                """+SALES_LINE_FIELDS+"""
                JOIN sales_order o ON (l.factory_id,l.order_id)=(o.factory_id,o.id)
                JOIN factory f ON l.factory_id=f.id
                WHERE l.factory_id=? AND l.id=?
                """,factory,line);
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Map<String,Object> detail(UUID factory, UUID actor, UUID order) {
        access.require(factory,actor,false,SALES,PLANNER,PURCHASER,WAREHOUSE);
        var result = data.require("""
                SELECT s.id,s.number,s.state,s.version,s.customer_id AS "customerId",s.due_date AS "dueDate",
                    c.name AS "customerName" FROM sales_order s JOIN customer c ON (s.factory_id,s.customer_id)=(c.factory_id,c.id)
                WHERE s.factory_id=? AND s.id=?
                """,factory,order);
        var lines = jdbc.queryForList("SELECT "+SALES_LINE_FIELDS+"WHERE l.factory_id=? AND l.order_id=? ORDER BY m.code,l.id",factory,order);
        for (var line : lines) {
            if (line.get("bomId") != null && !"0".equals(line.get("pending"))) {
                line.put("demand", demand(factory,id(line,"bomId"),Long.parseLong((String)line.get("unallocated")),null));
            }
        }
        result.put("lines",lines);
        result.put("shipments",jdbc.queryForList("""
                SELECT s.id,s.number,s.order_line_id AS "orderLineId",s.shipped_at AS "shippedAt",
                       sum(i.quantity)::text AS quantity
                FROM shipment s JOIN sales_line l ON (s.factory_id,s.order_line_id)=(l.factory_id,l.id)
                JOIN shipment_line i ON (s.factory_id,s.id)=(i.factory_id,i.shipment_id)
                WHERE s.factory_id=? AND l.order_id=? GROUP BY s.factory_id,s.id ORDER BY s.shipped_at,s.id
                """,factory,order));
        return result;
    }

    @Transactional
    public Receipt save(UUID factory, UUID actor, UUID order, OrderInput input, UUID request) {
        var scope = access.require(factory,actor,true,SALES);
        data.require("SELECT id FROM customer WHERE factory_id=? AND id=?",factory,input.customerId());
        UUID id = order==null ? UUID.randomUUID() : order;
        if (order==null) {
            jdbc.update("INSERT INTO sales_order(factory_id,id,customer_id,due_date) VALUES (?,?,?,?)",factory,id,input.customerId(),input.dueDate());
        } else {
            if(input.version()==null||input.version()<1)throw ApiException.invalid("修改订单须提供当前版本。");
            var existing = lockOrder(factory,id);
            state(existing,"DRAFT");
            version(existing,input.version());
            jdbc.update("UPDATE sales_order SET customer_id=?,due_date=?,version=version+1 WHERE factory_id=? AND id=?",
                    input.customerId(),input.dueDate(),factory,id);
            jdbc.update("DELETE FROM sales_line WHERE factory_id=? AND order_id=?",factory,id);
        }
        for(var item:input.lines()) {
            data.require("SELECT id FROM material WHERE factory_id=? AND id=?",factory,item.materialId());
            jdbc.update("INSERT INTO sales_line(factory_id,id,order_id,material_id,quantity) VALUES (?,?,?,?,?)",
                    factory,UUID.randomUUID(),id,item.materialId(),quantity(item.quantity(),false));
        }
        return commands.audit(scope,"SALES_ORDER_SAVED",id,order==null?1:input.version()+1,request,Map.of("lines",input.lines().size()));
    }

    @Transactional
    public Receipt confirm(UUID factory, UUID actor, UUID id, UUID key, long expected, UUID request) {
        var scope = access.require(factory,actor,true,SALES);
        return commands.once(scope,"confirm-sales-order",key,List.of(id,expected),() -> {
            var order = lockOrder(factory,id);
            state(order,"DRAFT"); version(order,expected);
            var rows = jdbc.queryForList("SELECT id,material_id,quantity FROM sales_line WHERE factory_id=? AND order_id=? ORDER BY id FOR UPDATE",factory,id);
            for (var row : rows) {
                UUID bom = publishedBom(factory,id(row,"material_id"));
                demand(factory,bom,number(row,"quantity"),null);
                jdbc.update("""
                        UPDATE sales_line SET bom_id=?,demand_at=statement_timestamp(),version=version+1 WHERE factory_id=? AND id=?
                        """,bom,factory,id(row,"id"));
            }
            jdbc.update("UPDATE sales_order SET state='CONFIRMED',version=version+1 WHERE factory_id=? AND id=?",factory,id);
            return commands.audit(scope,"SALES_ORDER_CONFIRMED",id,expected+1,request,Map.of());
        });
    }

    @Transactional
    public Receipt refreshDemand(UUID factory, UUID actor, UUID lineId, UUID key, long expected, UUID request) {
        var scope = access.require(factory,actor,true,PLANNER);
        return commands.once(scope,"refresh-sales-demand",key,List.of(lineId,expected),() -> {
            var line = lockLine(factory,lineId);
            version(line,expected);
            if (line.get("bom_id")==null || line.get("close_reason")!=null || hasWork(factory,lineId)) {
                throw ApiException.conflict("DEMAND_FROZEN","只允许在工单下达前重算已确认的需求。");
            }
            UUID bom = publishedBom(factory,id(line,"material_id"));
            demand(factory,bom,number(line,"quantity"),null);
            jdbc.update("UPDATE sales_line SET bom_id=?,demand_at=statement_timestamp(),version=version+1 WHERE factory_id=? AND id=?",
                    bom,factory,lineId);
            return commands.audit(scope,"SALES_DEMAND_REFRESHED",lineId,expected+1,request,Map.of("bomId",bom));
        });
    }

    @Transactional
    public Receipt release(UUID factory, UUID actor, UUID lineId, UUID key, Release input, UUID request) {
        var scope = access.require(factory,actor,true,PLANNER);
        return commands.once(scope,"release-work-order",key,List.of(lineId,input),() -> {
            var line = lockLine(factory,lineId);
            version(line,input.version());
            if (line.get("bom_id")==null || line.get("close_reason")!=null) {
                throw ApiException.conflict("DEMAND_FROZEN","订单行须先确认需求且保持开放。");
            }
            UUID material=id(line,"material_id");
            var route=data.require("SELECT state FROM process_route WHERE factory_id=? AND id=? AND material_id=? FOR SHARE",
                    factory,input.routeId(),material);
            state(route,"PUBLISHED");
            UUID work=UUID.randomUUID();
            if(jdbc.update("""
                    INSERT INTO work_order(factory_id,id,sales_line_id,material_id,bom_id,route_id,target)
                    VALUES (?,?,?,?,?,?,?) ON CONFLICT(factory_id,sales_line_id) DO NOTHING
                    """,factory,work,lineId,material,line.get("bom_id"),input.routeId(),number(line,"quantity"))==0) {
                throw ApiException.conflict("WORK_ORDER_EXISTS","该订单行已有工单。");
            }
            return commands.audit(scope,"WORK_ORDER_RELEASED",work,1,request,Map.of("salesLineId",lineId));
        });
    }

    @Transactional
    public Receipt closeLine(UUID factory,UUID actor,UUID line,UUID key,long expected,String reason,UUID request) {
        var scope=access.require(factory,actor,true,SALES);
        if(reason==null||reason.isBlank()) throw ApiException.invalid("请填写短交原因。");
        return commands.once(scope,"short-close-sales-line",key,List.of(line,expected,reason.trim()),() -> {
            var row=lockLine(factory,line); version(row,expected);
            if(row.get("bom_id")==null||row.get("close_reason")!=null||number(row,"shipped")==number(row,"quantity")) {
                throw ApiException.conflict("SALES_LINE_NOT_OPEN","该订单行当前不可短交。");
            }
            var works=jdbc.queryForList("SELECT id FROM work_order WHERE factory_id=? AND sales_line_id=? FOR UPDATE",UUID.class,factory,line);
            if(!works.isEmpty()) {
                UUID work=works.getFirst();
                if(Boolean.TRUE.equals(jdbc.queryForObject("""
                        SELECT EXISTS(SELECT 1 FROM execution_batch e
                            LEFT JOIN stock_lot l ON (e.factory_id,e.id)=(l.factory_id,l.execution_id)
                            LEFT JOIN stock_balance b ON (l.factory_id,l.id)=(b.factory_id,b.lot_id)
                            WHERE e.factory_id=? AND e.work_order_id=? AND
                                (e.state IN ('PLANNED','RUNNING') OR b.on_hand>0))
                        """,Boolean.class,factory,work))) {
                    throw ApiException.conflict("ACTIVE_PRODUCTION_REMAINS","请先结算执行批并处理剩余和待判定成品。");
                }
                jdbc.update("UPDATE work_order SET state='CLOSED',version=version+1 WHERE factory_id=? AND id=?",factory,work);
            }
            jdbc.update("UPDATE sales_line SET close_reason=?,version=version+1 WHERE factory_id=? AND id=?",reason.trim(),factory,line);
            syncOrder(factory,id(row,"order_id"));
            return commands.audit(scope,"SALES_LINE_SHORT_CLOSED",line,expected+1,request,Map.of("reason",reason.trim()));
        });
    }

    @Transactional
    public Receipt ship(UUID factory,UUID actor,UUID lineId,UUID key,Ship input,UUID request) {
        var scope=access.require(factory,actor,true,WAREHOUSE);
        var items=input.lines().stream().map(item -> new Shipped(item.lotId(),item.locationId(),quantity(item.quantity(),false))).toList();
        return commands.once(scope,"ship-sales-line",key,List.of(lineId,input.version(),items),() -> {
            var line=lockLine(factory,lineId); version(line,input.version());
            if(line.get("bom_id")==null||line.get("close_reason")!=null) throw ApiException.conflict("SALES_LINE_NOT_OPEN","该订单行当前不可发货。");
            long total=items.stream().mapToLong(Shipped::quantity).reduce(0,(sum,qty)->add(sum,qty));
            if(total>number(line,"quantity")-number(line,"shipped")) throw ApiException.conflict("SHIPMENT_EXCEEDS_ORDER","发货量超过订单待发量。");
            UUID work=id(data.require("SELECT id FROM work_order WHERE factory_id=? AND sales_line_id=? FOR UPDATE",
                    factory,lineId),"id");
            var lotIds=items.stream().map(Shipped::lot).distinct().sorted().toList();
            for(UUID lotId:lotIds) {
                var lot=stock.lockLot(factory,lotId);
                data.require("""
                        SELECT l.id FROM stock_lot l JOIN execution_batch e ON (l.factory_id,l.execution_id)=(e.factory_id,e.id)
                        WHERE l.factory_id=? AND l.id=? AND e.work_order_id=?
                        """,factory,lotId,work);
                stock.requireReleased(lot);
            }
            var totals=new TreeMap<StockKey,Long>();
            items.forEach(item->totals.merge(new StockKey(item.lot(),item.location()),item.quantity(),(a,b)->add(a,b)));
            totals.forEach((item,qty)->{
                var balance=stock.balance(factory,item.lot(),item.location());
                if(qty>balance.onHand()-balance.reserved()) throw ApiException.conflict("INSUFFICIENT_STOCK","放行成品数量不足。");
            });
            UUID shipment=UUID.randomUUID();
            jdbc.update("INSERT INTO shipment(factory_id,id,order_line_id) VALUES (?,?,?)",factory,shipment,lineId);
            for(var item:items) {
                UUID id=UUID.randomUUID();
                jdbc.update("INSERT INTO shipment_line(factory_id,id,shipment_id,lot_id,location_id,quantity) VALUES (?,?,?,?,?,?)",
                        factory,id,shipment,item.lot(),item.location(),item.quantity());
                stock.post(factory,item.lot(),item.location(),shipment,id,"SHIPMENT",-item.quantity(),0,null);
            }
            jdbc.update("UPDATE sales_line SET shipped=shipped+?,version=version+1 WHERE factory_id=? AND id=?",total,factory,lineId);
            jdbc.update("""
                    UPDATE work_order SET state='CLOSED',version=version+1 WHERE factory_id=? AND id=?
                    AND EXISTS(SELECT 1 FROM sales_line WHERE factory_id=? AND id=? AND shipped=quantity)
                    AND NOT EXISTS(SELECT 1 FROM execution_batch WHERE factory_id=? AND work_order_id=? AND state IN ('PLANNED','RUNNING'))
                    """,factory,work,factory,lineId,factory,work);
            syncOrder(factory,id(line,"order_id"));
            return commands.audit(scope,"SHIPMENT_POSTED",shipment,1,request,Map.of("salesLineId",lineId,"quantity",Long.toString(total)));
        });
    }

    public List<Map<String,Object>> demand(UUID factory, UUID bom, long target, UUID execution) {
        var components=jdbc.queryForList("""
                SELECT c.material_id,m.code,m.unit,c.units,
                   (SELECT coalesce(sum(b.on_hand-b.reserved),0) FROM stock_balance b
                    JOIN stock_lot l ON (b.factory_id,b.lot_id)=(l.factory_id,l.id)
                    WHERE l.factory_id=c.factory_id AND l.material_id=c.material_id AND l.state='RELEASED')::text AS available,
                   (SELECT coalesce(sum(p.quantity-p.received),0) FROM purchase_order_line p
                    JOIN purchase_order h ON (p.factory_id,p.order_id)=(h.factory_id,h.id)
                    WHERE p.factory_id=c.factory_id AND p.material_id=c.material_id AND h.state IN ('SENT','PARTIAL'))::text AS inbound
                FROM bom_component c JOIN material m ON (c.factory_id,c.material_id)=(m.factory_id,m.id)
                WHERE c.factory_id=? AND c.bom_id=? ORDER BY m.code,c.material_id
                """,factory,bom);
        var result=new ArrayList<Map<String,Object>>();
        for(var part:components) {
            UUID material=id(part,"material_id");
            long required=multiply(target,number(part,"units"));
            Map<String,Object> committed=execution==null ? Map.of("consumed",0L,"line",0L,"reserved",0L) : data.require("""
                    SELECT
                    (SELECT coalesce(sum(i.consumed),0)::bigint FROM material_issue i
                        JOIN stock_lot b ON (i.factory_id,i.lot_id)=(b.factory_id,b.id)
                        WHERE i.factory_id=? AND i.execution_id=? AND b.material_id=?) AS consumed,
                    (SELECT coalesce(sum(i.issued-i.consumed-i.returned),0)::bigint FROM material_issue i
                        JOIN stock_lot b ON (i.factory_id,i.lot_id)=(b.factory_id,b.id)
                        WHERE i.factory_id=? AND i.execution_id=? AND b.material_id=? AND b.state='RELEASED') AS line,
                    (SELECT coalesce(sum(r.quantity-r.issued-r.released),0)::bigint FROM stock_reservation r
                        JOIN stock_lot b ON (r.factory_id,r.lot_id)=(b.factory_id,b.id)
                        WHERE r.factory_id=? AND r.execution_id=? AND b.material_id=? AND b.state='RELEASED') AS reserved
                    """,factory,execution,material,factory,execution,material,factory,execution,material);
            long need=Math.max(0,required-number(committed,"consumed")-number(committed,"line")-number(committed,"reserved"));
            var available=new java.math.BigInteger((String)part.get("available"));
            var item=new LinkedHashMap<String,Object>();
            item.put("materialId",material); item.put("code",part.get("code")); item.put("unit",part.get("unit"));
            item.put("required",Long.toString(required)); item.put("consumed",committed.get("consumed").toString());
            item.put("lineSide",committed.get("line").toString()); item.put("reserved",committed.get("reserved").toString());
            item.put("remaining",Long.toString(need)); item.put("shortage",java.math.BigInteger.valueOf(need).subtract(available).max(java.math.BigInteger.ZERO).toString());
            item.put("available",part.get("available")); item.put("inbound",part.get("inbound"));
            result.add(item);
        }
        return result;
    }

    Map<String,Object> lockLine(UUID factory, UUID id) {
        UUID order=id(data.require("SELECT order_id FROM sales_line WHERE factory_id=? AND id=?",factory,id),"order_id");
        lockOrder(factory,order);
        return data.require("SELECT * FROM sales_line WHERE factory_id=? AND id=? FOR UPDATE",factory,id);
    }

    private Map<String,Object> lockOrder(UUID factory, UUID id) {
        return data.require("SELECT * FROM sales_order WHERE factory_id=? AND id=? FOR UPDATE",factory,id);
    }

    private boolean hasWork(UUID factory,UUID line) {
        return Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS(SELECT 1 FROM work_order WHERE factory_id=? AND sales_line_id=?)",
                Boolean.class,factory,line));
    }

    private UUID publishedBom(UUID factory,UUID material) {
        return jdbc.queryForList("SELECT id FROM bill_of_materials WHERE factory_id=? AND material_id=? AND state='PUBLISHED' FOR SHARE",
                UUID.class,factory,material).stream().findFirst().orElseThrow(()->ApiException.conflict("BOM_REQUIRED","成品需要已发布的 BOM。"));
    }

    private void syncOrder(UUID factory,UUID order) {
        jdbc.update("""
                UPDATE sales_order s SET version=version+1,state=CASE
                    WHEN NOT EXISTS(SELECT 1 FROM sales_line l WHERE l.factory_id=s.factory_id AND l.order_id=s.id AND l.shipped<l.quantity)
                       THEN 'SHIPPED'
                    WHEN NOT EXISTS(SELECT 1 FROM sales_line l WHERE l.factory_id=s.factory_id AND l.order_id=s.id
                         AND l.shipped<l.quantity AND l.close_reason IS NULL) THEN 'CLOSED'
                    WHEN EXISTS(SELECT 1 FROM sales_line l WHERE l.factory_id=s.factory_id AND l.order_id=s.id AND l.shipped>0)
                       THEN 'PARTIAL' ELSE 'CONFIRMED' END WHERE s.factory_id=? AND s.id=?
                """,factory,order);
    }

    static long multiply(long quantity,long factor) {
        try { return Math.multiplyExact(quantity,factor); }
        catch (ArithmeticException error) { throw ApiException.invalid("BOM 需求或工时超出支持范围。"); }
    }

    record OrderInput(@NotNull UUID customerId,@NotNull LocalDate dueDate,@Min(0) Long version,
                      @NotEmpty @Size(max=100) List<@NotNull @Valid OrderLine> lines) {}
    record OrderLine(@NotNull UUID materialId,@NotNull @Size(max=19) String quantity) {}
    record Release(@Min(1) long version,@NotNull UUID routeId) {}
    record Ship(@Min(1) long version,@NotEmpty @Size(max=100) List<@NotNull @Valid ShipLine> lines) {}
    record ShipLine(@NotNull UUID lotId,@NotNull UUID locationId,@NotNull @Size(max=19) String quantity) {}
    private record Shipped(UUID lot,UUID location,long quantity) {}
    private record StockKey(UUID lot,UUID location) implements Comparable<StockKey> {
        @Override public int compareTo(StockKey other) {
            int order=lot.compareTo(other.lot);
            return order!=0?order:location.compareTo(other.location);
        }
    }
}
