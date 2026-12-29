package io.manulattice.investigation;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;

/** Exact material totals inside the authorized order line's repeatable-read snapshot. */
final class DeliveryMaterialDemand {
    private DeliveryMaterialDemand() {}
    // Each run can cover only its own target. Shared stock is applied once per material;
    // an unreceived purchase is disclosed but never counted as stock.
    static List<Map<String,Object>> summarize(JdbcTemplate jdbc, UUID factory, UUID bom, UUID work, long unallocated) {
        return jdbc.queryForList("""
                WITH params AS (SELECT ?::uuid AS factory, ?::uuid AS bom, ?::uuid AS work, ?::numeric AS unallocated),
                runs AS (
                    SELECT e.factory_id,e.id,e.target FROM execution_batch e, params p
                    WHERE (e.factory_id,e.work_order_id)=(p.factory,p.work)
                      AND e.state IN ('PLANNED','RUNNING') AND e.rework_lot_id IS NULL
                ), components AS (
                    SELECT c.factory_id,c.material_id,c.units,m.code,m.unit
                    FROM params p JOIN bom_component c ON (c.factory_id,c.bom_id)=(p.factory,p.bom)
                    JOIN material m ON (m.factory_id,m.id)=(c.factory_id,c.material_id)
                ), credits AS (
                    SELECT i.execution_id,l.material_id,
                        i.consumed::numeric + CASE WHEN l.state='RELEASED' THEN i.issued-i.consumed-i.returned ELSE 0 END AS qty
                    FROM runs e JOIN material_issue i ON (i.factory_id,i.execution_id)=(e.factory_id,e.id)
                    JOIN stock_lot l ON (l.factory_id,l.id)=(i.factory_id,i.lot_id)
                    UNION ALL
                    SELECT r.execution_id,l.material_id,(r.quantity-r.issued-r.released)::numeric
                    FROM runs e JOIN stock_reservation r ON (r.factory_id,r.execution_id)=(e.factory_id,e.id)
                    JOIN stock_lot l ON (l.factory_id,l.id)=(r.factory_id,r.lot_id) AND l.state='RELEASED'
                ), per_run AS (
                    SELECT execution_id,material_id,sum(qty) AS quantity FROM credits GROUP BY execution_id,material_id
                ), covered AS (
                    SELECT cr.material_id,sum(least(e.target::numeric*c.units,cr.quantity)) AS quantity
                    FROM per_run cr JOIN runs e ON e.id=cr.execution_id
                    JOIN components c ON c.material_id=cr.material_id GROUP BY cr.material_id
                ), targets AS (
                    SELECT p.unallocated+(SELECT coalesce(sum(target),0) FROM runs) AS quantity FROM params p
                ), demand AS (
                    SELECT c.material_id,c.code,c.unit,t.quantity*c.units-coalesce(v.quantity,0) AS required,
                        (SELECT coalesce(sum(b.on_hand-b.reserved),0) FROM stock_balance b
                         JOIN stock_lot l ON (b.factory_id,b.lot_id)=(l.factory_id,l.id)
                         WHERE l.factory_id=c.factory_id AND l.material_id=c.material_id AND l.state='RELEASED') AS available,
                        (SELECT coalesce(sum(pl.quantity-pl.received),0) FROM purchase_order_line pl
                         JOIN purchase_order po ON (po.factory_id,po.id)=(pl.factory_id,pl.order_id)
                         WHERE pl.factory_id=c.factory_id AND pl.material_id=c.material_id AND po.state IN ('SENT','PARTIAL')) AS inbound
                    FROM components c CROSS JOIN targets t LEFT JOIN covered v ON v.material_id=c.material_id
                    WHERE t.quantity>0
                )
                SELECT material_id,code,unit,required::text,available::text,inbound::text,
                    greatest(required-available,0)::text AS shortage,
                    count(*) OVER () AS material_count,
                    count(*) FILTER (WHERE demand.required>demand.available) OVER () AS insufficient_count
                FROM demand
                ORDER BY (demand.required>demand.available) DESC,code,material_id
                LIMIT 30
                """,factory,bom,work,unallocated);
    }
}
