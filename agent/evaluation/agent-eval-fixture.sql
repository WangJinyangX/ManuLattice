-- Run only in the verifier's new database, before any business fixtures are seeded.
BEGIN;
SET LOCAL search_path TO app, public;
SELECT f.id AS factory, a.id AS actor FROM factory f JOIN factory_membership m ON m.factory_id=f.id
JOIN account a ON a.id=m.account_id WHERE f.code='manufacture' AND a.username='manufacture-admin' \gset

CREATE FUNCTION pg_temp.eval_id(name text) RETURNS uuid LANGUAGE sql IMMUTABLE
AS $$ SELECT md5('manulattice-agent-eval-v2:' || name)::uuid $$;

INSERT INTO membership_role(factory_id, account_id, subject_type, role_code)
SELECT :'factory', :'actor', 'INTERNAL', role FROM unnest(ARRAY['QUALITY_INSPECTOR','PLANNER']) role
ON CONFLICT DO NOTHING;

INSERT INTO material(factory_id,id,code,name,unit)
SELECT :'factory',pg_temp.eval_id(name),'EVAL-'||upper(name),name,'件'
FROM unnest(ARRAY['raw','ready','product','stocked-product','scope-raw','scope-product']) name;
INSERT INTO stock_warehouse(factory_id,id,code,name) VALUES (:'factory',pg_temp.eval_id('warehouse'),'EVAL-W','评测仓');
INSERT INTO stock_location(factory_id,id,warehouse_id,code,name)
VALUES (:'factory',pg_temp.eval_id('location'),pg_temp.eval_id('warehouse'),'EVAL-L','评测库位');
INSERT INTO supplier(factory_id,id,code,name) VALUES (:'factory',pg_temp.eval_id('supplier'),'EVAL-S','合成供应商');
INSERT INTO purchase_application(factory_id,id,supplier_id,currency,reason,state)
VALUES (:'factory',pg_temp.eval_id('application'),pg_temp.eval_id('supplier'),'CNY','合成评测','APPROVED');
INSERT INTO purchase_order(factory_id,id,application_id,supplier_id,currency,state)
VALUES (:'factory',pg_temp.eval_id('po'),pg_temp.eval_id('application'),pg_temp.eval_id('supplier'),'CNY','RECEIVED');
INSERT INTO purchase_order_line(factory_id,id,order_id,material_id,quantity,received,unit_price)
SELECT :'factory',pg_temp.eval_id('pol-'||name),pg_temp.eval_id('po'),pg_temp.eval_id(name),quantity,quantity,1
FROM (VALUES ('raw',55),('ready',50)) item(name,quantity);
INSERT INTO goods_receipt(factory_id,id,order_id) VALUES (:'factory',pg_temp.eval_id('receipt'),pg_temp.eval_id('po'));
INSERT INTO goods_receipt_line(factory_id,id,receipt_id,order_id,order_line_id,material_id,location_id,supplier_lot,quantity,unit_price,currency)
SELECT :'factory',pg_temp.eval_id('receipt-'||lot),pg_temp.eval_id('receipt'),pg_temp.eval_id('po'),pg_temp.eval_id('pol-'||material),
       pg_temp.eval_id(material),pg_temp.eval_id('location'),lot,quantity,1,'CNY'
FROM (VALUES ('parent','raw',50),('unused','raw',5),('ready-lot','ready',50)) item(lot,material,quantity);
INSERT INTO stock_lot(factory_id,id,number,material_id,receipt_line_id,parent_id,state)
SELECT :'factory',pg_temp.eval_id(lot),'EVAL-'||upper(lot),pg_temp.eval_id(material),pg_temp.eval_id('receipt-'||receipt),
       CASE WHEN parent IS NOT NULL THEN pg_temp.eval_id(parent) END,state
FROM (VALUES ('parent','raw','parent',NULL,'SPLIT'),('released','raw','parent','parent','RELEASED'),
             ('held','raw','parent','parent','ISOLATED'),('unused','raw','unused',NULL,'ISOLATED'),
             ('ready-lot','ready','ready-lot',NULL,'RELEASED')) item(lot,material,receipt,parent,state);
INSERT INTO stock_balance(factory_id,lot_id,location_id,on_hand)
SELECT :'factory',pg_temp.eval_id(lot),pg_temp.eval_id('location'),quantity
FROM (VALUES ('parent',0),('released',0),('held',10),('unused',5),('ready-lot',50)) item(lot,quantity);

INSERT INTO customer(factory_id,id,code,name) VALUES (:'factory',pg_temp.eval_id('customer'),'EVAL-C','合成客户');
INSERT INTO bill_of_materials(factory_id,id,material_id,revision,state)
SELECT :'factory',pg_temp.eval_id('bom-'||product),pg_temp.eval_id(product),1,'PUBLISHED'
FROM unnest(ARRAY['product','stocked-product','scope-product']) product;
INSERT INTO bom_component(factory_id,bom_id,material_id,units)
VALUES (:'factory',pg_temp.eval_id('bom-product'),pg_temp.eval_id('raw'),1),
       (:'factory',pg_temp.eval_id('bom-stocked-product'),pg_temp.eval_id('ready'),1),
       (:'factory',pg_temp.eval_id('bom-scope-product'),pg_temp.eval_id('scope-raw'),1);
INSERT INTO process_route(factory_id,id,material_id,revision,state)
SELECT :'factory',pg_temp.eval_id('route-'||product),pg_temp.eval_id(product),1,'PUBLISHED'
FROM unnest(ARRAY['product','stocked-product','scope-product']) product;

CREATE TEMP TABLE eval_orders ON COMMIT DROP AS
SELECT * FROM (VALUES
    ('shortage','product','PARTIAL',100,60,5),('downtime','stocked-product','CONFIRMED',10,0,5),
    ('combined','product','CONFIRMED',30,0,5),('overdue','product','CONFIRMED',6,0,-5),
    ('shipped','product','SHIPPED',40,40,-5),('draft','product','DRAFT',12,0,5),
    ('awaiting','product','CONFIRMED',40,0,5),('isolated','product','CONFIRMED',40,0,5),
    ('scrapped','product','CONFIRMED',40,0,5),('split','product','PARTIAL',20,20,-5),
    ('closed','product','CLOSED',13,8,-5),('open-scope','scope-product','CONFIRMED',31,0,5),
    ('large','product','PARTIAL',102,51,5)) orders(label,product,state,quantity,shipped,due_offset);
INSERT INTO sales_order(factory_id,id,customer_id,number,due_date,state)
SELECT :'factory',pg_temp.eval_id('order-'||label),pg_temp.eval_id('customer'),'EVAL-SO-'||upper(label),
       (SELECT (now() AT TIME ZONE time_zone)::date FROM factory WHERE id=:'factory')+due_offset,state
FROM eval_orders;
INSERT INTO sales_line(factory_id,id,order_id,material_id,quantity,shipped,bom_id)
SELECT :'factory',pg_temp.eval_id('line-'||label),pg_temp.eval_id('order-'||label),pg_temp.eval_id(product),quantity,shipped,
       CASE WHEN state<>'DRAFT' THEN pg_temp.eval_id('bom-'||product) END
FROM eval_orders;
INSERT INTO sales_line(factory_id,id,order_id,material_id,quantity,bom_id)
VALUES (:'factory',pg_temp.eval_id('line-split-open'),pg_temp.eval_id('order-split'),pg_temp.eval_id('stocked-product'),5,
        pg_temp.eval_id('bom-stocked-product'));
UPDATE sales_line SET close_reason='客户同意短交' WHERE factory_id=:'factory' AND id=pg_temp.eval_id('line-closed');
INSERT INTO work_order(factory_id,id,sales_line_id,material_id,bom_id,route_id,target,allocated,state)
SELECT :'factory',pg_temp.eval_id('work-'||label),pg_temp.eval_id('line-'||label),pg_temp.eval_id(product),
       pg_temp.eval_id('bom-'||product),pg_temp.eval_id('route-'||product),quantity,
       CASE WHEN label='scrapped' THEN 0 WHEN label IN ('shortage','closed') THEN shipped ELSE quantity END,
       CASE WHEN label IN ('shipped','split','closed') THEN 'CLOSED' WHEN label IN ('combined','downtime') THEN 'RELEASED' ELSE 'RUNNING' END
FROM eval_orders WHERE label NOT IN ('overdue','draft');
INSERT INTO execution_batch(factory_id,id,work_order_id,target,number,state,produced,released_quota,settlement_reason)
SELECT :'factory',pg_temp.eval_id('run-'||label),pg_temp.eval_id('work-'||label),target,'EVAL-RUN-'||upper(label),state,
       produced,CASE WHEN label='scrapped' THEN produced ELSE 0 END,CASE WHEN state='FINISHED' THEN '合成验收' END
FROM (VALUES ('shortage',60,'FINISHED',60),('shipped',40,'FINISHED',40),('large',102,'FINISHED',102),
             ('awaiting',40,'FINISHED',40),('isolated',40,'FINISHED',40),('scrapped',40,'FINISHED',40),
             ('split',20,'FINISHED',20),('closed',8,'FINISHED',8),
             ('downtime',10,'PLANNED',0),('combined',30,'PLANNED',0)) batch(label,target,state,produced);
-- Independent D12 receipt: 30 released stock units, all reserved exclusively by
-- the displayed first 30 normal runs. The actual 31st run alone needs one unit.
-- A distinct material/PO/lot prevents these receipts from changing legacy cases.
INSERT INTO purchase_application(factory_id,id,supplier_id,currency,reason,state)
VALUES (:'factory',pg_temp.eval_id('scope-app'),pg_temp.eval_id('supplier'),'CNY','D12','APPROVED');
INSERT INTO purchase_order(factory_id,id,application_id,supplier_id,currency,state)
VALUES (:'factory',pg_temp.eval_id('scope-po'),pg_temp.eval_id('scope-app'),pg_temp.eval_id('supplier'),'CNY','RECEIVED');
INSERT INTO purchase_order_line(factory_id,id,order_id,material_id,quantity,received,unit_price)
VALUES (:'factory',pg_temp.eval_id('scope-pol'),pg_temp.eval_id('scope-po'),pg_temp.eval_id('scope-raw'),30,30,1);
INSERT INTO goods_receipt(factory_id,id,order_id) VALUES (:'factory',pg_temp.eval_id('scope-receipt'),pg_temp.eval_id('scope-po'));
INSERT INTO goods_receipt_line(factory_id,id,receipt_id,order_id,order_line_id,material_id,location_id,supplier_lot,quantity,unit_price,currency)
VALUES (:'factory',pg_temp.eval_id('scope-in'),pg_temp.eval_id('scope-receipt'),pg_temp.eval_id('scope-po'),
        pg_temp.eval_id('scope-pol'),pg_temp.eval_id('scope-raw'),pg_temp.eval_id('location'),'SCOPE-30',30,1,'CNY');
INSERT INTO stock_lot(factory_id,id,number,material_id,receipt_line_id,state)
VALUES (:'factory',pg_temp.eval_id('scope-lot'),'EVAL-SCOPE-LOT',pg_temp.eval_id('scope-raw'),pg_temp.eval_id('scope-in'),'RELEASED');
INSERT INTO stock_balance(factory_id,lot_id,location_id,on_hand,reserved)
VALUES (:'factory',pg_temp.eval_id('scope-lot'),pg_temp.eval_id('location'),30,30);
INSERT INTO execution_batch(factory_id,id,work_order_id,target,number,state)
SELECT :'factory',pg_temp.eval_id('scope-run-'||i),pg_temp.eval_id('work-open-scope'),1,
       'EVAL-SCOPE-'||lpad(i::text,3,'0'),'PLANNED' FROM generate_series(1,31) i;
INSERT INTO stock_reservation(factory_id,id,lot_id,location_id,demand_id,quantity,execution_id)
SELECT :'factory',pg_temp.eval_id('scope-reservation-'||i),pg_temp.eval_id('scope-lot'),pg_temp.eval_id('location'),
       pg_temp.eval_id('line-open-scope'),1,pg_temp.eval_id('scope-run-'||i) FROM generate_series(1,30) i;
INSERT INTO stock_lot(factory_id,id,number,material_id,execution_id,state)
SELECT :'factory',pg_temp.eval_id('output-'||label),'EVAL-OUT-'||upper(label),pg_temp.eval_id('product'),pg_temp.eval_id('run-'||label),
       CASE label WHEN 'awaiting' THEN 'PENDING_INSPECTION' WHEN 'isolated' THEN 'ISOLATED' WHEN 'scrapped' THEN 'SCRAPPED' ELSE 'RELEASED' END
FROM unnest(ARRAY['shortage','shipped','large','awaiting','isolated','scrapped','split','closed']) label;
INSERT INTO stock_balance(factory_id,lot_id,location_id,on_hand)
SELECT :'factory',pg_temp.eval_id('output-'||label),pg_temp.eval_id('location'),quantity
FROM (VALUES ('shortage',0),('shipped',0),('large',51),('awaiting',40),('isolated',40),('scrapped',0),
             ('split',0),('closed',0)) stock(label,quantity);
INSERT INTO stock_reservation(factory_id,id,lot_id,location_id,demand_id,quantity,execution_id,issued)
VALUES (:'factory',pg_temp.eval_id('reservation'),pg_temp.eval_id('released'),pg_temp.eval_id('location'),
        pg_temp.eval_id('line-shipped'),40,pg_temp.eval_id('run-shipped'),40);
INSERT INTO material_issue(factory_id,id,execution_id,reservation_id,lot_id,location_id,issued,consumed)
VALUES (:'factory',pg_temp.eval_id('issue'),pg_temp.eval_id('run-shipped'),pg_temp.eval_id('reservation'),pg_temp.eval_id('released'),
        pg_temp.eval_id('location'),40,40);
INSERT INTO material_usage(factory_id,id,execution_id,issue_id,lot_id,quantity)
VALUES (:'factory',pg_temp.eval_id('usage'),pg_temp.eval_id('run-shipped'),pg_temp.eval_id('issue'),pg_temp.eval_id('released'),40);

CREATE TEMP TABLE eval_shipments ON COMMIT DROP AS
SELECT * FROM (VALUES ('shortage',1,60),('shipped',1,25),('shipped',2,15),('split',1,20),('closed',1,8)) ship(label,serial,quantity)
UNION ALL SELECT 'large',serial,1 FROM generate_series(1,51) serial;
INSERT INTO shipment(factory_id,id,order_line_id,number)
SELECT :'factory',pg_temp.eval_id('ship-'||label||'-'||serial),pg_temp.eval_id('line-'||label),'EVAL-SHIP-'||upper(label)||'-'||serial
FROM eval_shipments;
INSERT INTO shipment_line(factory_id,id,shipment_id,lot_id,location_id,quantity)
SELECT :'factory',pg_temp.eval_id('ship-line-'||label||'-'||serial),pg_temp.eval_id('ship-'||label||'-'||serial),
       pg_temp.eval_id('output-'||label),pg_temp.eval_id('location'),quantity
FROM eval_shipments;

INSERT INTO operation_definition(factory_id,id,code,name) VALUES (:'factory',pg_temp.eval_id('operation'),'EVAL-CUT','合成工序');
INSERT INTO device(factory_id,id,code,name) VALUES (:'factory',pg_temp.eval_id('device'),'EVAL-CUTTER','合成设备');
INSERT INTO execution_step(factory_id,id,execution_id,position,operation_id,setup_minutes,unit_minutes)
SELECT :'factory',pg_temp.eval_id('step-'||label),pg_temp.eval_id('run-'||label),1,pg_temp.eval_id('operation'),0,1
FROM unnest(ARRAY['downtime','combined']) label;
INSERT INTO device_booking(factory_id,id,step_id,device_id,starts_at,ends_at)
SELECT :'factory',pg_temp.eval_id('booking-'||label),pg_temp.eval_id('step-'||label),pg_temp.eval_id('device'),
       now()+delay, now()+delay+interval '30 minutes'
FROM (VALUES ('downtime',interval '1 hour'),('combined',interval '2 hours')) bookings(label,delay);
INSERT INTO maintenance_task(factory_id,id,device_id,kind,state,description)
VALUES (:'factory',pg_temp.eval_id('maintenance'),pg_temp.eval_id('device'),'REPAIR','IN_PROGRESS','合成停机记录');
INSERT INTO device_downtime(factory_id,id,device_id,task_id,kind,starts_at)
VALUES (:'factory',pg_temp.eval_id('stop'),pg_temp.eval_id('device'),pg_temp.eval_id('maintenance'),'ACTUAL',now()-interval '5 minutes');

INSERT INTO supplier_correction(factory_id,id,supplier_id,lot_id,title,problem,state)
VALUES (:'factory',pg_temp.eval_id('correction'),pg_temp.eval_id('supplier'),pg_temp.eval_id('unused'),
        '合成整改','核对隔离品计量记录','AWAITING_SUPPLIER');
CREATE TEMP TABLE eval_files ON COMMIT DROP AS
SELECT * FROM (VALUES ('approved',true,'合成整改附件：待核实计量仪器的校准记录。'),
                     ('private',false,'EVAL-UNAUTHORIZED-ATTACHMENT')) file(name,allowed,content);
INSERT INTO correction_attachment(factory_id,id,correction_id,name,content_type,size_bytes,sha256,share_with_supplier,created_by,allow_model)
SELECT :'factory',pg_temp.eval_id('file-'||name),pg_temp.eval_id('correction'),name||'.txt','text/plain',
       octet_length(content),encode(sha256(convert_to(content,'UTF8')),'hex'),false,:'actor',allowed
FROM eval_files;
INSERT INTO correction_attachment_payload(factory_id,attachment_id,content)
SELECT :'factory',pg_temp.eval_id('file-'||name),convert_to(content,'UTF8') FROM eval_files;

INSERT INTO audit_event(id,factory_id,actor_id,action,object_id,object_version,occurred_at,request_id,summary)
SELECT pg_temp.eval_id('old-audit-'||label),:'factory',:'actor','INVESTIGATION_REVIEWED',pg_temp.eval_id(label),1,
       '2020-01-15 12:00:00+00',pg_temp.eval_id('old-request-'||label),
       jsonb_build_object('scenario','QUALITY','usage',jsonb_build_object('inputTokens',input,'outputTokens',output))
FROM (VALUES ('legacy-known',40,5),('legacy-empty',0,0)) records(label,input,output);
COMMIT;
