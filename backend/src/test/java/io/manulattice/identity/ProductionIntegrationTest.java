package io.manulattice.identity;

import static io.manulattice.identity.IdentityIntegrationTest.*;
import static org.assertj.core.api.Assertions.assertThat;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

class ProductionIntegrationTest {
    private static String factory;
    private static Browser buyer, purchaseApproval, warehouse, inspector, qualityApproval, sales, planner, operator, maintainer, analyst;
    private static Browser admin;
    private static String zone;
    private static ModelFixture model;

    @BeforeAll
    static void prepare() throws Exception {
        model=new ModelFixture();
        IdentityIntegrationTest.start(model.configuration());
        int offset=12-OffsetDateTime.now(ZoneOffset.UTC).getHour();
        zone=offset==0?"UTC":"Etc/GMT"+(offset>0?"-":"+")+Math.abs(offset);
        factory="/api/v1/factories/"+bootstrapFixture("manufacture","生产样板厂",zone,"manufacture-admin");
        admin=loginFixture("manufacture-admin",true);
        buyer=worker(admin,"manufacturing-buyer","PURCHASER");
        purchaseApproval=worker(admin,"manufacturing-purchase-approval","PURCHASE_APPROVER");
        warehouse=worker(admin,"manufacturing-warehouse","WAREHOUSE");
        inspector=worker(admin,"manufacturing-inspector","QUALITY_INSPECTOR");
        qualityApproval=worker(admin,"manufacturing-quality-approval","QUALITY_APPROVER");
        sales=worker(admin,"manufacturing-sales","SALES");
        planner=worker(admin,"manufacturing-planner","PLANNER");
        operator=worker(admin,"manufacturing-operator","OPERATOR");
        maintainer=worker(admin,"manufacturing-maintainer","MAINTENANCE");
        analyst=worker(admin,"manufacturing-analyst","ANALYST");
    }

    @AfterAll
    static void stop() {
        try {
            IdentityIntegrationTest.stop();
        } finally {
            if(model!=null) model.close();
        }
    }

    @Test
    void freezesDemandAndTracesTwoDeliveriesToActualMaterialAndEquipment() {
        var day=LocalDate.now(java.time.ZoneId.of(zone));
        var reportPath="/reports?from="+day+"&through="+day;
        var before=details(analyst,reportPath).get("incoming");
        assertThat(before.findValuesAsString("unit")).doesNotContain("千克");
        String raw=create(buyer,"/master/materials",Map.of("code","STEEL","name","钢坯","unit","千克"));
        String product=create(buyer,"/master/materials",Map.of("code","BRACKET","name","支架","unit","件"));
        String depot=create(buyer,"/master/warehouses",Map.of("code","W-01","name","样板仓"));
        String location=create(buyer,"/master/locations",Map.of("code","R-01","name","样板库位","warehouseId",depot));
        String supplier=create(buyer,"/master/suppliers",Map.of("code","SUPPLY","name","样板供应商"));
        String iqc=create(buyer,"/master/specs",Map.of("materialId",raw,"criteria","钢坯验收"));
        command(buyer,"/master/specs/"+iqc+"/publish",Map.of("version",1));
        String customer=create(sales,"/production/catalog/customers",Map.of("code","CUSTOMER","name","样板客户"));
        String cut=create(planner,"/production/catalog/operations",Map.of("code","CUT","name","切割"));
        String bend=create(planner,"/production/catalog/operations",Map.of("code","BEND","name","折弯"));
        String firstDevice=device("CUTTER",cut);
        String secondDevice=device("BENDER",bend);
        String bom=setup("boms", Map.of("materialId",product,"components",List.of(Map.of("materialId",raw,"units","1"))));
        String route=setup("routes", Map.of("materialId",product,"steps",List.of(stepDefinition(cut),stepDefinition(bend))));
        setup("finalSpecs",Map.of("materialId",product,"criteria","外观与尺寸均满足合成规格"));
        String order=create(sales,"/sales-orders",Map.of("customerId",customer,"dueDate",LocalDate.now().plusDays(4).toString(),
                "lines",List.of(Map.of("materialId",product,"quantity","100"))));
        command(sales,"/sales-orders/"+order+"/confirm",Map.of("version",1));
        var demand=details(sales,"/sales-orders/"+order).get("lines").get(0);
        assertThat(demand.get("demand").get(0).get("shortage").asString()).isEqualTo("100");
        String line=id(demand);
        command(planner,"/production/catalog/boms/"+bom+"/disable",Map.of("version",2));
        setup("boms",Map.of("materialId",product,"components",List.of(Map.of("materialId",raw,"units","2"))));
        String purchase = purchase(supplier,raw,line,"110");
        var poLine=id(details(warehouse,"/purchase-orders/"+purchase).get("lines").get(0));
        String firstReceipt=receive(purchase,poLine,location,2,"RAW-60","60");
        incoming("RAW-60","60","0");
        String lotA=rawLot("RAW-60");
        String work=command(planner,"/sales-lines/"+line+"/work-order",Map.of("version",2,"routeId",route));
        String first=execution(work,1,"60");
        String second=execution(work,2,"40");
        var shortage=investigate(planner,"DELIVERY",line);
        assertThat(shortage.get("status").asString()).isEqualTo("COMPLETED");
        assertThat(shortage.get("facts").findValuesAsString("text"))
                .filteredOn(text->text.contains("缺料")).singleElement().asString().contains("缺料 40","放行可用 60");
        assertFailure(planner.submit(factory+"/work-orders/"+work+"/executions",Map.of("version",3,"quantity","1"),UUID.randomUUID()),
                409,"WORK_CAPACITY_EXCEEDED");
        assertFailure(planner.submit(factory+"/sales-lines/"+line+"/refresh-demand",Map.of("version",2),UUID.randomUUID()),
                409,"DEMAND_FROZEN");
        command(planner,"/production/catalog/routes/"+route+"/disable",Map.of("version",2));

        var firstCut=step(first,0);
        var secondCut=step(second,0);
        var base=OffsetDateTime.now(ZoneOffset.UTC).minusSeconds(2).truncatedTo(ChronoUnit.MILLIS);
        book(firstCut,firstDevice,base,60);
        assertFailure(planner.submit(factory+"/production-steps/"+id(secondCut)+"/book",
                booking(secondCut,firstDevice,base.plusMinutes(59),40),UUID.randomUUID()),409,"DEVICE_BOOKING_OVERLAP");
        book(secondCut,firstDevice,base.plusMinutes(60),40);
        command(planner,"/production-steps/"+id(secondCut)+"/cancel-booking",Map.of("version",2));
        assertThat(details(planner,"/production-steps/"+id(step(first,1))+"/candidates").size()).isPositive();
        reserveIssue(first,lotA,location,"60");
        start(first,0);
        var issued=run(first).get("issues").get(0);
        command(operator,"/executions/"+first+"/issues/"+id(issued)+"/consume",Map.of("version",1,"quantity","10"));
        assertFailure(operator.submit(factory+"/production-steps/"+id(firstCut)+"/report",
                Map.of("version",3,"good","60","bad","0"),UUID.randomUUID()),409,"REPORT_EXCEEDS_CONSUMPTION");
        command(operator,"/executions/"+first+"/issues/"+id(issued)+"/consume",Map.of("version",2,"quantity","50"));
        reportComplete(first,0,"60");
        processSecond(first,secondDevice,"60");
        String finishedA=finish(first,location);
        assertFailure(warehouse.submit(factory+"/sales-lines/"+line+"/shipments",
                shipment(2,finishedA,location,"1"),UUID.randomUUID()),409,"LOT_NOT_RELEASED");
        approveFinished(first,true);
        String shipA=command(warehouse,"/sales-lines/"+line+"/shipments",shipment(2,finishedA,location,"60"));
        assertThat(shipA).isNotBlank();
        assertThat(details(sales,"/sales-orders/"+order).get("state").asString()).isEqualTo("PARTIAL");
        var explanation=investigate(planner,"DELIVERY",line);
        assertThat(explanation.get("status").asString()).isEqualTo("COMPLETED");
        assertThat(explanation.get("usageState").asString()).isEqualTo("MEASURED");
        assertThat(explanation.get("facts").findValuesAsString("text").toString()).contains("已发 60","待发 40","缺料 40","尚未超过承诺日");
        model.response=input->Map.of("status","COMPLETED","decision",Map.of("factIds",List.of("delivery-state"),
                "questions",List.of(),"suggestions",List.of()),"usage",Map.of("inputTokens",123,"outputTokens",42));
        try {
            var beforeFailure=productionSnapshot();
            var omitted=investigate(planner,"DELIVERY",line);
            assertThat(omitted.get("status").asString()).isEqualTo("INVALID_MODEL");
            assertThat(productionSnapshot()).isEqualTo(beforeFailure);
            assertThat(omitted.get("usageState").asString()).isEqualTo("MEASURED");
        } finally {
            model.response=ModelFixture::complete;
        }

        var cutB=step(second,0);
        book(cutB,firstDevice,OffsetDateTime.now(ZoneOffset.UTC).minusSeconds(1),40);
        assertFailure(operator.submit(factory+"/production-steps/"+id(cutB)+"/start",
                Map.of("version",4),UUID.randomUUID()),409,"EXECUTION_SHORT_OF_MATERIAL");
        assertThat(run(second).get("state").asString()).isEqualTo("PLANNED");
        String receipt=receive(purchase,poLine,location,3,"RAW-50","50");
        incoming("RAW-50","40","10");
        String lotB=rawLot("RAW-50");
        reserveIssue(second,lotB,location,"40");
        start(second,0);
        var issuedB=run(second).get("issues").get(0);
        command(operator,"/executions/"+second+"/issues/"+id(issuedB)+"/consume",Map.of("version",1,"quantity","40"));
        reportComplete(second,0,"40");
        processSecond(second,secondDevice,"40");
        String finishedB=finish(second,location);
        assertThat(investigate(planner,"DELIVERY",line).get("facts").findValuesAsString("text").toString())
                .contains("已发 60；待发 40","成品待终检 40").doesNotContain("缺料");
        approveFinished(second,true);
        var captured=new CountDownLatch(1);
        var resume=new CountDownLatch(1);
        model.response=input->{
            assertThat(input.get("facts").findValuesAsString("text").toString()).contains("已发 60","待发 40");
            captured.countDown();
            await(resume);
            return ModelFixture.complete(input);
        };
        String shipB;
        try {
            var session=loginFixture("manufacturing-planner",false);
            var duringShipment=CompletableFuture.supplyAsync(()->investigate(session,"DELIVERY",line));
            await(captured);
            shipB=command(warehouse,"/sales-lines/"+line+"/shipments",shipment(3,finishedB,location,"40"));
            resume.countDown();
            var stale=duringShipment.join();
            assertThat(stale.get("status").asString()).isEqualTo("STALE");
            assertThat(stale.get("facts").size()).isZero();
        } finally {
            resume.countDown();
            model.response=ModelFixture::complete;
        }
        assertThat(details(sales,"/sales-orders/"+order).get("state").asString()).isEqualTo("SHIPPED");
        assertThat(find(details(planner,"/work-orders?size=100"),"id",work).get("state").asString()).isEqualTo("CLOSED");

        var reverse=details(warehouse,"/trace/shipment/"+shipB+"?forward=false").get("nodes");
        assertThat(reverse.findValuesAsString("id")).contains(receipt,finishedB,lotB,second).doesNotContain(firstReceipt,finishedA,first);
        assertThat(reverse.findValuesAsString("deviceCode")).contains("CUTTER","BENDER");
        assertThat(reverse.findValuesAsString("lotId")).contains(lotB);
        var forward=details(warehouse,"/trace/receipt/"+receipt).get("nodes");
        assertThat(forward.findValuesAsString("id")).contains(finishedB,shipB).doesNotContain(finishedA,shipA);
        var held=find(forward,"state","ISOLATED");
        assertThat(held.get("quantity").asString()).isEqualTo("10");
        assertThat(held.get("sourceQuantity").asString()).isEqualTo("50");
        var isolatedTrace=details(warehouse,"/trace/lot/"+id(held)).get("nodes");
        assertThat(isolatedTrace.findValuesAsString("id")).containsExactly(id(held));
        var quality=investigate(inspector,"QUALITY",id(find(forward,"state","SPLIT")));
        assertThat(quality.get("status").asString()).isEqualTo("COMPLETED");
        assertThat(quality.get("facts").findValuesAsString("text").toString()).contains("相关成品 40 件","已发货 40 件","隔离在库 10 千克");
        var isolated=investigate(inspector,"QUALITY",id(held));
        assertThat(isolated.get("facts").findValuesAsString("text").toString()).contains("相关成品 0","已发货 0","隔离在库 10 千克");
        int attempts=model.calls.get();
        assertFailure(warehouse.submit(factory+"/investigations",Map.of("scenario","QUALITY","targetId",id(held)),UUID.randomUUID()),403,"ACTION_FORBIDDEN");
        assertFailure(inspector.submit(factory+"/investigations",Map.of("scenario","QUALITY","targetId",UUID.randomUUID()),UUID.randomUUID()),404,"NOT_FOUND");
        assertThat(model.calls.get()).isEqualTo(attempts);
        model.response=input->Map.of("status","COMPLETED","decision",Map.of("factIds",input.get("facts").findValuesAsString("id"),
                        "questions",List.of(),"suggestions",List.of(Map.of("text","虚构引用",
                                "references",List.of(Map.of("sourceId",id(held),"excerpt","不存在的证据"))))),
                "usage",Map.of("inputTokens",100,"outputTokens",50));
        try {
            assertThat(investigate(inspector,"QUALITY",id(held)).get("status").asString()).isEqualTo("INVALID_MODEL");
        } finally {
            model.response=ModelFixture::complete;
        }
        var account=body(admin.write("POST",factory+"/members",internal("quality-revoked-during-investigation","QUALITY_INSPECTOR"),201));
        var revocable=loginFixture("quality-revoked-during-investigation",false);
        var entered=new CountDownLatch(2);
        var finishCalls=new CountDownLatch(1);
        model.response=input->{
            entered.countDown();
            await(finishCalls);
            return ModelFixture.complete(input);
        };
        try {
            var firstCall=CompletableFuture.supplyAsync(()->revocable.submit(factory+"/investigations",
                    Map.of("scenario","QUALITY","targetId",id(held)),UUID.randomUUID()));
            var secondQualitySession=loginFixture("manufacturing-inspector",false);
            var secondCall=CompletableFuture.supplyAsync(()->investigate(secondQualitySession,"QUALITY",id(held)));
            await(entered);
            assertThat(investigate(qualityApproval,"QUALITY",id(held)).get("status").asString()).isEqualTo("BUSY");
            admin.write("PUT",factory+"/members/"+id(account),Map.of("version",1,"active",false,"roles",List.of()),200);
            finishCalls.countDown();
            assertFailure(firstCall.join(),404,"NOT_FOUND");
            assertThat(secondCall.join().get("status").asString()).isEqualTo("COMPLETED");
        } finally {
            finishCalls.countDown();
            model.response=ModelFixture::complete;
        }
        model.response=input->Map.of("status","TIMEOUT");
        try {
            var beforeFailure=productionSnapshot();
            var timedOut=investigate(inspector,"QUALITY",id(held));
            assertThat(timedOut.get("status").asString()).isEqualTo("TIMEOUT");
            assertThat(timedOut.get("usageState").asString()).isEqualTo("UNKNOWN");
            assertThat(timedOut.get("usage").isNull()).isTrue();
            assertThat(productionSnapshot()).isEqualTo(beforeFailure);
        } finally {
            model.response=ModelFixture::complete;
        }
        var after=find(details(analyst,reportPath).get("incoming"),"unit","千克");
        assertThat(after.get("numerator").asString()).isEqualTo("100");
        assertThat(after.get("denominator").asString()).isEqualTo("110");
        assertFailure(warehouse.get(factory+reportPath),403,"ACTION_FORBIDDEN");
    }

    @Test
    void shortageIncludesEveryEligibleExecutionEvenWhenTheScheduleEvidenceIsBounded() {
        String raw=create(buyer,"/master/materials",Map.of("code","SCOPE-RAW","name","覆盖测试原料","unit","件"));
        String product=create(buyer,"/master/materials",Map.of("code","SCOPE-FG","name","覆盖测试产品","unit","件"));
        String supplier=create(buyer,"/master/suppliers",Map.of("code","SCOPE-S","name","覆盖测试供应商"));
        String iqc=create(buyer,"/master/specs",Map.of("materialId",raw,"criteria","合成原料验收"));
        command(buyer,"/master/specs/"+iqc+"/publish",Map.of("version",1));
        String depot=create(buyer,"/master/warehouses",Map.of("code","SCOPE-W","name","覆盖测试仓"));
        String loc=create(buyer,"/master/locations",Map.of("code","SCOPE-L","name","覆盖测试库位","warehouseId",depot));
        String customer=create(sales,"/production/catalog/customers",Map.of("code","SCOPE-C","name","覆盖测试客户"));
        String operation=create(planner,"/production/catalog/operations",Map.of("code","SCOPE-OP","name","核对工序"));
        String bom=setup("boms",Map.of("materialId",product,"components",List.of(Map.of("materialId",raw,"units","1"))));
        String route=setup("routes",Map.of("materialId",product,"steps",List.of(stepDefinition(operation))));
        setup("finalSpecs",Map.of("materialId",product,"criteria","合成成品验收"));
        String order=create(sales,"/sales-orders",Map.of("customerId",customer,"dueDate",LocalDate.now().plusDays(4).toString(),
                "lines",List.of(Map.of("materialId",product,"quantity","64"))));
        command(sales,"/sales-orders/"+order+"/confirm",Map.of("version",1));
        String line=id(details(sales,"/sales-orders/"+order).get("lines").get(0));
        String po=purchase(supplier,raw,line,"64");
        String poLine=id(details(warehouse,"/purchase-orders/"+po).get("lines").get(0));
        receive(po,poLine,loc,2,"SCOPE-63","63");
        incoming("SCOPE-63","63","0");
        String work=command(planner,"/sales-lines/"+line+"/work-order",Map.of("version",2,"routeId",route));
        // Allocate through the public API. Document numbers are text (RUN-100 sorts before
        // RUN-99), so deliberately select the first 30 by the released caller's ordering
        // when all 31 exist. The 31st display row is the only one left unreserved.
        String lot=rawLot("SCOPE-63");
        var tenant=UUID.fromString(factory.substring(factory.lastIndexOf('/')+1));
        var workId=UUID.fromString(work);
        var ledger=new java.util.LinkedHashSet<UUID>();
        var ledgerDb=new org.springframework.jdbc.core.JdbcTemplate(isolatedRuntimeSource());
        UUID withheld=null;
        int reserved=0;
        for (int n=1;n<=64;n++) {
            UUID run=UUID.fromString(execution(work,n,"1"));
            assertThat(ledger.add(run)).isTrue();
            List<UUID> toReserve=List.of();
            if(n==31) {
                var ordered=ledgerDb.queryForList("SELECT id FROM execution_batch WHERE factory_id=? AND work_order_id=? ORDER BY number,id",UUID.class,tenant,workId);
                assertThat(ordered).containsExactlyInAnyOrderElementsOf(ledger);
                withheld=ordered.get(30);
                toReserve=ordered.subList(0,30);
            } else if(n>31) toReserve=List.of(run);
            for(UUID selected:toReserve) {
                command(warehouse,"/executions/"+selected+"/reservations",Map.of("lines",
                        List.of(Map.of("lotId",lot,"locationId",loc,"quantity","1"))));
                reserved++;
            }
            if(n!=29 && n!=30 && n!=31 && n!=64) continue;
            io.manulattice.investigation.DemandQueryProbe.verify(isolatedRuntimeSource(),isolatedOrderFulfillment(),
                    tenant,UUID.fromString(bom),workId,n,reserved,withheld);
            long started=System.nanoTime();
            var answer=investigate(planner,"DELIVERY",line);
            long elapsed=TimeUnit.NANOSECONDS.toMillis(System.nanoTime()-started);
            assertThat(answer.get("status").asString()).isEqualTo("COMPLETED");
            System.out.printf("delivery coverage: runs=%d evidenceMs=%d sources=%d%n",n,elapsed,answer.get("sources").size());
            var facts=answer.get("facts").findValuesAsString("text");
            String remaining="尚需 "+(64-reserved)+" 件";
            String available="放行可用 "+(63-reserved)+" 件";
            assertThat(facts).as("all %s eligible runs",n).anySatisfy(t->assertThat(t)
                    .contains(remaining,available,"缺料 1 件","未收采购 1 件"));
            String coverage="全部 "+n+" 个开放非返工执行批";
            assertThat(facts).anySatisfy(t->assertThat(t).contains(coverage,"共核算 1 种原料","供给不足 1 种"));
            if(n>30) assertThat(answer.get("truncated").asBoolean()).isTrue();
            assertThat(answer.get("sources").size()).isLessThanOrEqualTo(30);
        }
        assertFailure(warehouse.submit(factory+"/investigations",Map.of("scenario","DELIVERY","targetId",line),UUID.randomUUID()),
                403,"ACTION_FORBIDDEN");
    }

    private static JsonNode investigate(Browser browser,String scenario,String target) {
        var response=browser.submit(factory+"/investigations",Map.of("scenario",scenario,"targetId",target),UUID.randomUUID());
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        return body(response);
    }

    private static void await(CountDownLatch latch) {
        try {
            assertThat(latch.await(8,TimeUnit.SECONDS)).isTrue();
        } catch(InterruptedException error) {
            Thread.currentThread().interrupt();
            throw new AssertionError(error);
        }
    }

    @Test
    void suspendsWorkDuringDowntimeAndCarriesMixedEvidenceThroughIsolatedRework() {
        String raw=create(buyer,"/master/materials",Map.of("code","QUALITY-RAW","name","隔离单原料","unit","件"));
        String product=create(buyer,"/master/materials",Map.of("code","QUALITY-FG","name","返工成品","unit","件"));
        String depot=create(buyer,"/master/warehouses",Map.of("code","QUALITY-W","name","质量仓"));
        String location=create(buyer,"/master/locations",Map.of("code","QUALITY-L","name","质量库位","warehouseId",depot));
        String supplier=create(buyer,"/master/suppliers",Map.of("code","QUALITY-S","name","质量供应商"));
        String otherSupplier=create(buyer,"/master/suppliers",Map.of("code","QUALITY-OTHER","name","其他供应商"));
        Browser vendor=supplierWorker("quality-vendor",supplier);
        Browser otherVendor=supplierWorker("quality-vendor-other",otherSupplier);
        String iqc=create(buyer,"/master/specs",Map.of("materialId",raw,"criteria","批次检查"));
        command(buyer,"/master/specs/"+iqc+"/publish",Map.of("version",1));
        String customer=create(sales,"/production/catalog/customers",Map.of("code","QUALITY-C","name","质量样板客户"));
        String cut=create(planner,"/production/catalog/operations",Map.of("code","QUALITY-CUT","name","切割"));
        String bend=create(planner,"/production/catalog/operations",Map.of("code","QUALITY-BEND","name","折弯"));
        String cutter=device("QUALITY-CUTTER",cut),bender=device("QUALITY-BENDER",bend);
        setup("boms",Map.of("materialId",product,"components",List.of(Map.of("materialId",raw,"units","1"))));
        String spec=setup("processSpecs",Map.of("materialId",product,"criteria","切割试片合格"));
        String route=setup("routes",Map.of("materialId",product,"steps",List.of(
                Map.of("operationId",cut,"setupMinutes",0,"unitMinutes",1,"processSpecId",spec),stepDefinition(bend))));
        setup("finalSpecs",Map.of("materialId",product,"criteria","成品整批终检"));
        LocalDate day=LocalDate.now(java.time.ZoneId.of(zone));
        String order=create(sales,"/sales-orders",Map.of("customerId",customer,"dueDate",day.plusDays(3).toString(),
                "lines",List.of(Map.of("materialId",product,"quantity","6"))));
        command(sales,"/sales-orders/"+order+"/confirm",Map.of("version",1));
        String line=id(details(sales,"/sales-orders/"+order).get("lines").get(0));
        String po=purchase(supplier,raw,line,"8");
        String poLine=id(details(warehouse,"/purchase-orders/"+po).get("lines").get(0));
        String firstReceipt=receive(po,poLine,location,2,"QUALITY-LOT-A","4");
        incoming("QUALITY-LOT-A","4","0");
        String secondReceipt=receive(po,poLine,location,3,"QUALITY-LOT-B","4");
        incoming("QUALITY-LOT-B","3","1");
        String rawA=rawLot("QUALITY-LOT-A"),rawB=rawLot("QUALITY-LOT-B");
        var held=find(details(warehouse,"/trace/receipt/"+secondReceipt).get("nodes"),"state","ISOLATED");
        String pending="/lot-quality/"+id(held)+"/dispositions";
        String reinspection=command(inspector,pending,Map.of("kind","REINSPECT","reason","复测仍不合格","passed",false));
        assertFailure(inspector.submit(factory+pending,Map.of("kind","RETURN_SUPPLIER","reason","重复占用"),UUID.randomUUID()),
                409,"DISPOSITION_PENDING");
        command(qualityApproval,pending+"/"+reinspection+"/approve",Map.of("version",1));
        String returned=command(inspector,pending,Map.of("kind","RETURN_SUPPLIER","reason","复检后退供"));
        command(qualityApproval,pending+"/"+returned+"/approve",Map.of("version",1));
        var heldDetails=details(inspector,"/lot-quality/"+id(held)).get("dispositions");
        assertThat(find(heldDetails,"id",returned).get("priorId").asString()).isEqualTo(reinspection);
        assertThat(details(warehouse,"/purchase-orders/"+po).get("lines").get(0).get("received").asString()).isEqualTo("8");

        String correction=command(inspector,"/supplier-corrections",Map.of("lotId",id(held),"title","样板纠正措施","problem","表面质量偏差"));
        String correctionPath="/supplier-corrections/"+correction;
        assertFailure(vendor.get(factory+correctionPath),404,"NOT_FOUND");
        command(inspector,correctionPath+"/publish",Map.of("version",1));
        assertFailure(otherVendor.get(factory+correctionPath),404,"NOT_FOUND");
        assertThat(details(vendor,correctionPath).has("lotId")).isFalse();
        command(vendor,correctionPath+"/submit",Map.of("version",2,"text","提交措施与成因"));
        assertFailure(otherVendor.submit(factory+correctionPath+"/submit",Map.of("version",3,"text","他方不能提交"),UUID.randomUUID()),404,"NOT_FOUND");
        command(qualityApproval,correctionPath+"/close",Map.of("version",3,"text","已验证退供","dispositionId",returned));
        assertThat(details(vendor,correctionPath).get("state").asString()).isEqualTo("CLOSED");

        String work=command(planner,"/sales-lines/"+line+"/work-order",Map.of("version",2,"routeId",route));
        String run=execution(work,1,"6");
        command(warehouse,"/executions/"+run+"/reservations",Map.of("lines",List.of(
                Map.of("lotId",rawA,"locationId",location,"quantity","3"),Map.of("lotId",rawB,"locationId",location,"quantity","3"))));
        var rawRecord=find(details(inspector,"/lot-quality?released=true"),"id",rawA);
        command(inspector,"/lot-quality/"+rawA+"/isolate",Map.of("version",rawRecord.get("version").asLong(),"reason","异常排查"));
        assertThat(run(run).get("reservations").findValuesAsString("remaining")).contains("0","3");
        String rawReinspection=command(inspector,"/lot-quality/"+rawA+"/dispositions",Map.of("kind","REINSPECT","reason","整批复检合格","passed",true));
        command(qualityApproval,"/lot-quality/"+rawA+"/dispositions/"+rawReinspection+"/approve",Map.of("version",1));
        command(warehouse,"/executions/"+run+"/reservations",Map.of("lines",List.of(Map.of("lotId",rawA,"locationId",location,"quantity","3"))));
        for(var reservation:run(run).get("reservations")) {
            if(!reservation.get("remaining").asString().equals("0"))
                command(warehouse,"/executions/"+run+"/reservations/"+id(reservation)+"/issue",Map.of("quantity","3"));
        }
        book(step(run,0),cutter,OffsetDateTime.now(ZoneOffset.UTC).minusSeconds(1),15);
        String task=command(operator,"/maintenance",Map.of("kind","REPAIR","deviceId",cutter,"description","液压检测"));
        var future=OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(2);
        assertFailure(maintainer.submit(factory+"/maintenance/"+task+"/downtime",
                Map.of("start",future.toString(),"end",future.plusMinutes(2).toString()),UUID.randomUUID()),409,"DEVICE_BOOKING_OVERLAP");
        String actual=command(maintainer,"/maintenance/"+task+"/downtime",Map.of());
        var planned=step(run,0);
        assertFailure(operator.submit(factory+"/production-steps/"+id(planned)+"/start",
                Map.of("version",planned.get("version").asLong()),UUID.randomUUID()),409,"DEVICE_DOWNTIME");
        assertThat(details(planner,"/maintenance/downtime/"+actual+"/impact").findValuesAsString("executionId")).contains(run);
        command(maintainer,"/maintenance/downtime/"+actual+"/resume",Map.of("version",1));
        start(run,0);
        var rawIssue=find(run(run).get("issues"),"lotNumber",rawRecord.get("number").asString());
        String rawIssuePath="/executions/"+run+"/issues/"+id(rawIssue)+"/consume";
        command(operator,rawIssuePath,Map.of("version",1,"quantity","1"));
        String recall=command(inspector,"/recalls",Map.of("sourceLotId",rawA,"reason","混批在制影响复核"));
        String recallPath="/recalls/"+recall;
        var initial=details(inspector,recallPath).get("items");
        assertThat(initial.findValuesAsString("kind")).containsExactlyInAnyOrder("LOT","LINE_SIDE","WIP");
        assertThat(find(initial,"kind","LINE_SIDE").get("quantity").asString()).isEqualTo("2");
        var wip=find(initial,"kind","WIP");
        String wipPath=recallPath+"/items/"+id(wip);
        command(inspector,wipPath+"/assign",Map.of("version",1,"owner","manufacturing-operator"));
        assertThat(details(operator,recallPath).get("items").findValuesAsString("kind")).containsExactly("WIP");
        assertFailure(operator.submit(factory+wipPath+"/complete",Map.of("version",2,"evidence","在制尚未结算"),UUID.randomUUID()),
                409,"RECALL_IMPACT_ACTIVE");
        assertFailure(vendor.get(factory+recallPath),403,"ACTION_FORBIDDEN");
        for(var issue:run(run).get("issues")) {
            command(operator,"/executions/"+run+"/issues/"+id(issue)+"/consume",
                    Map.of("version",issue.get("version").asLong(),"quantity",issue.get("remaining").asString()));
        }
        String actualDuringStep=command(maintainer,"/maintenance/"+task+"/downtime",Map.of());
        var running=step(run,0);
        assertFailure(operator.submit(factory+"/production-steps/"+id(running)+"/report",
                Map.of("version",running.get("version").asLong(),"good","6","bad","0"),UUID.randomUUID()),409,"DEVICE_DOWNTIME");
        String exceptions="/production/quality/exceptions";
        String candidates="/production/quality/exception-candidates?id="+run;
        assertThat(details(operator,candidates).get(0).get("code").asString()).isEqualTo(run(run).get("number").asString());
        var application=Map.of("executionId",run,"reason","停机期间申请异常结算");
        String pendingException=command(operator,exceptions,application);
        assertThat(details(operator,candidates).size()).isZero();
        command(maintainer,"/maintenance/downtime/"+actualDuringStep+"/resume",Map.of("version",1));
        assertFailure(operator.submit(factory+"/production-steps/"+id(running)+"/report",
                Map.of("version",running.get("version").asLong(),"good","6","bad","0"),UUID.randomUUID()),409,"EXECUTION_EXCEPTION_PENDING");
        assertFailure(inspector.submit(factory+exceptions+"/"+pendingException+"/withdraw",Map.of("version",1),UUID.randomUUID()),
                403,"ACTION_FORBIDDEN");
        command(operator,exceptions+"/"+pendingException+"/withdraw",Map.of("version",1));
        assertThat(find(details(operator,exceptions),"id",pendingException).get("state").asString()).isEqualTo("CANCELLED");
        assertThat(id(details(inspector,candidates).get(0))).isEqualTo(run);
        String resubmitted=command(inspector,exceptions,application);
        command(qualityApproval,exceptions+"/"+resubmitted+"/return",Map.of("version",1));
        assertThat(find(details(operator,exceptions),"id",resubmitted).get("state").asString()).isEqualTo("RETURNED");
        assertFailure(qualityApproval.submit(factory+exceptions+"/"+resubmitted+"/approve",Map.of("version",1),UUID.randomUUID()),
                409,"VERSION_CONFLICT");
        reportComplete(run,0,"6");
        var finished=OffsetDateTime.parse(step(run,0).get("finishedAt").asString()).plus(1,ChronoUnit.MILLIS);
        book(step(run,1),bender,finished,6);
        var second=step(run,1);
        assertFailure(operator.submit(factory+"/production-steps/"+id(second)+"/start",
                Map.of("version",second.get("version").asLong()),UUID.randomUUID()),409,"PROCESS_INSPECTION_REQUIRED");
        approveProcess(run,true);
        start(run,1);
        reportComplete(run,1,"6");
        String original=finish(run,location);
        approveFinished(run,false);
        String rework=createRework(original);
        var withRework=investigate(planner,"DELIVERY",line);
        assertThat(withRework.get("facts").findValuesAsString("text")).anySatisfy(t->assertThat(t)
                .contains("全部 0 个开放非返工执行批","共核算 0 种原料","工序明细取 1/1"));
        command(planner,"/executions/"+rework+"/cancel",Map.of("version",1));
        var afterCancel=investigate(planner,"DELIVERY",line);
        assertThat(afterCancel.get("facts").findValuesAsString("text")).anySatisfy(t->assertThat(t)
                .contains("全部 0 个开放非返工执行批","共核算 0 种原料","工序明细取 0/0"));
        assertFailure(planner.get(factory+"/production-steps/"+id(step(rework,0))+"/candidates"),409,"EXECUTION_NOT_OPEN");
        String retry=createRework(original);
        var restored=OffsetDateTime.parse(find(details(maintainer,"/maintenance/"+task+"/downtime"),"id",actualDuringStep).get("end").asString());
        book(step(retry,0),cutter,restored.plus(1,ChronoUnit.MILLIS),12);
        start(retry,0);
        reportComplete(retry,0,"6");
        approveProcess(retry,true);
        processSecond(retry,bender,"6");
        String good=finish(retry,location);
        approveFinished(retry,true);
        command(maintainer,"/maintenance/"+task+"/claim",Map.of("version",1));
        assertFailure(warehouse.submit(factory+"/maintenance/"+task+"/spares",
                Map.of("version",2,"lotId",good,"locationId",location,"quantity","1"),UUID.randomUUID()),409,"FINISHED_LOT_NOT_SPARE");

        var finalLot=find(details(inspector,"/lot-quality?released=true"),"id",good);
        command(warehouse,"/sales-lines/"+line+"/shipments",shipment(2,good,location,"2"));
        command(inspector,"/lot-quality/"+good+"/isolate",Map.of("version",finalLot.get("version").asLong(),"reason","发货后复查余量"));
        assertThat(details(inspector,"/lot-quality/"+good).get("shipments").get(0).get("quantity").asString()).isEqualTo("2");
        assertFailure(warehouse.submit(factory+"/sales-lines/"+line+"/shipments",shipment(3,good,location,"4"),UUID.randomUUID()),
                409,"LOT_NOT_RELEASED");
        String release=command(inspector,"/lot-quality/"+good+"/dispositions",Map.of("kind","REINSPECT","reason","余量复检通过","passed",true));
        command(qualityApproval,"/lot-quality/"+good+"/dispositions/"+release+"/approve",Map.of("version",1));
        String ship=command(warehouse,"/sales-lines/"+line+"/shipments",shipment(3,good,location,"4"));
        var trace=details(inspector,"/trace/shipment/"+ship+"?forward=false").get("nodes");
        assertThat(trace.findValuesAsString("id")).contains(good,retry,original,run,rawA,rawB,firstReceipt,secondReceipt).doesNotContain(rework);
        assertThat(find(details(planner,"/work-orders?size=100"),"id",work).get("allocated").asString()).isEqualTo("6");
        assertFailure(inspector.submit(factory+recallPath+"/submit",Map.of("version",1),UUID.randomUUID()),409,"RECALL_IMPACT_CHANGED");
        command(inspector,recallPath+"/refresh",Map.of("version",1));
        var refreshed=details(inspector,recallPath).get("items");
        assertThat(refreshed.findValuesAsString("kind")).filteredOn("SHIPMENT"::equals).hasSize(2);
        command(inspector,recallPath+"/refresh",Map.of("version",2));
        assertThat(details(inspector,recallPath).get("items").size()).isEqualTo(refreshed.size());

        var dates="?from="+day+"&through="+day;
        var report=details(analyst,"/reports"+dates);
        assertThat(find(report.get("downtime"),"deviceCode","QUALITY-CUTTER").get("seconds").asDouble()).isPositive();
        assertThat(details(analyst,"/reports/downtime"+dates).findValuesAsString("id")).contains(actual,actualDuringStep);
        var materials=details(analyst,"/reports/cost"+dates);
        assertThat(materials.findValuesAsString("executionId")).contains(run).doesNotContain(retry);

        String rejectedOrder=create(sales,"/sales-orders",Map.of("customerId",customer,"dueDate",day.plusDays(3).toString(),
                "lines",List.of(Map.of("materialId",product,"quantity","1"))));
        command(sales,"/sales-orders/"+rejectedOrder+"/confirm",Map.of("version",1));
        String rejectedLine=id(details(sales,"/sales-orders/"+rejectedOrder).get("lines").get(0));
        String rejectedWork=command(planner,"/sales-lines/"+rejectedLine+"/work-order",Map.of("version",2,"routeId",route));
        String rejected=execution(rejectedWork,1,"1");
        reserveIssue(rejected,rawA,location,"1");
        book(step(rejected,0),cutter,restored.plus(1,ChronoUnit.MILLIS),2);
        start(rejected,0);
        var rejectedIssue=run(rejected).get("issues").get(0);
        command(operator,"/executions/"+rejected+"/issues/"+id(rejectedIssue)+"/consume",Map.of("version",1,"quantity","1"));
        reportComplete(rejected,0,"1");
        approveProcess(rejected,false);
        var rejectedTask=find(details(operator,"/work-queue/production").get("items"),"id",rejected);
        assertThat(rejectedTask.get("status").asString()).isEqualTo("PROCESS_INSPECTION_FAILED");
        assertThat(step(rejected,0).get("qualityBlock").asString()).isEqualTo("PROCESS_INSPECTION_FAILED");
        var rejectedNext=step(rejected,1);
        var rejectedCutFinish=OffsetDateTime.parse(step(rejected,0).get("finishedAt").asString());
        book(rejectedNext,bender,rejectedCutFinish.plus(1,ChronoUnit.MILLIS),2);
        assertFailure(operator.submit(factory+"/production-steps/"+id(rejectedNext)+"/start",
                Map.of("version",step(rejected,1).get("version").asLong()),UUID.randomUUID()),409,"PROCESS_INSPECTION_REQUIRED");
        String scrap=command(inspector,"/production/quality/exceptions",Map.of("executionId",rejected,"reason","过程检验整批不通过"));
        command(qualityApproval,"/production/quality/exceptions/"+scrap+"/approve",Map.of("version",1));
        assertThat(run(rejected).get("releasedQuota").asString()).isEqualTo("1");
        assertThat(find(details(planner,"/work-orders?size=100"),"id",rejectedWork).get("allocated").asString()).isEqualTo("0");
    }

    private static Browser supplierWorker(String username,String supplier) {
        var membership=new java.util.HashMap<>(internal(username,"SUPPLIER"));
        membership.put("subjectType","SUPPLIER");
        membership.put("supplierId",supplier);
        admin.write("POST",factory+"/members",membership,201);
        return loginFixture(username,false);
    }

    private static String createRework(String lot) {
        String path="/lot-quality/"+lot;
        String id=command(inspector,path+"/dispositions",Map.of("kind","REWORK","reason","整批返工"));
        command(qualityApproval,path+"/dispositions/"+id+"/approve",Map.of("version",1));
        return find(details(inspector,path).get("dispositions"),"id",id).get("newExecutionId").asString();
    }

    private static void approveProcess(String run,boolean passed) {
        var report=find(details(inspector,"/production/quality"),"executionId",run);
        String path="/production/quality/"+id(report);
        command(inspector,path+"/submit",Map.of("version",1,"passed",passed,"evidence","已检查试片"));
        command(qualityApproval,path+"/approve",Map.of("version",2));
    }

    @Test
    void isolatesMixedFinishedOutputAndReleasesQuotaOnlyAfterSeparateScrapApproval() throws Exception {
        String raw=create(buyer,"/master/materials",Map.of("code","FAIL-STEEL","name","复产钢坯","unit","件"));
        String product=create(buyer,"/master/materials",Map.of("code","FAIL-BRACKET","name","复产支架","unit","件"));
        String depot=create(buyer,"/master/warehouses",Map.of("code","FAIL-W","name","复产仓"));
        String location=create(buyer,"/master/locations",Map.of("code","FAIL-R","name","复产库位","warehouseId",depot));
        String supplier=create(buyer,"/master/suppliers",Map.of("code","FAIL-S","name","复产供应商"));
        String iqc=create(buyer,"/master/specs",Map.of("materialId",raw,"criteria","复产来料标准"));
        command(buyer,"/master/specs/"+iqc+"/publish",Map.of("version",1));
        String customer=create(sales,"/production/catalog/customers",Map.of("code","FAIL-C","name","复产订单客户"));
        String cut=create(planner,"/production/catalog/operations",Map.of("code","FAIL-CUT","name","复产切割"));
        String bend=create(planner,"/production/catalog/operations",Map.of("code","FAIL-BEND","name","复产折弯"));
        String cutting=device("FAIL-DEVICE-A",cut),bending=device("FAIL-DEVICE-B",bend);
        setup("boms", Map.of("materialId",product,"components",List.of(Map.of("materialId",raw,"units","1"))));
        String route=setup("routes",Map.of("materialId",product,"steps",List.of(stepDefinition(cut),stepDefinition(bend))));
        setup("finalSpecs",Map.of("materialId",product,"criteria","复产终检规格"));
        String order=create(sales,"/sales-orders",Map.of("customerId",customer,"dueDate",LocalDate.now().plusDays(5).toString(),
                "lines",List.of(Map.of("materialId",product,"quantity","100"))));
        command(sales,"/sales-orders/"+order+"/confirm",Map.of("version",1));
        String line=id(details(sales,"/sales-orders/"+order).get("lines").get(0));
        String po=purchase(supplier,raw,line,"110");
        var poLine=id(details(warehouse,"/purchase-orders/"+po).get("lines").get(0));
        var incoming=List.of(List.of("REMAKE-A","60","60","0"),List.of("REMAKE-X","15","15","0"),List.of("REMAKE-Y","35","25","10"));
        int version=2;
        for(var sample:incoming) {
            receive(po,poLine,location,version++,sample.get(0),sample.get(1));
            incoming(sample.get(0),sample.get(2),sample.get(3));
        }
        String work=command(planner,"/sales-lines/"+line+"/work-order",Map.of("version",2,"routeId",route));
        String creation=factory+"/work-orders/"+work+"/executions";
        var attempts=race(()->planner.submit(creation,Map.of("version",1,"quantity","60"),UUID.randomUUID()),
                ()->planner.submit(creation,Map.of("version",1,"quantity","60"),UUID.randomUUID()));
        assertThat(attempts.stream().map(result->result.statusCode())).containsExactlyInAnyOrder(200,409);
        String a=id(body(attempts.stream().filter(result->result.statusCode()==200).findFirst().orElseThrow()));
        String b=execution(work,2,"40");
        String lotA=rawLot("REMAKE-A"),mixA=rawLot("REMAKE-X"),mixB=rawLot("REMAKE-Y");
        competeForStock(a,b,lotA,location);
        reserveIssue(a,lotA,location,"60");
        runProduct(a,cutting,bending,location,"60");
        String finishedA=run(a).get("finishedLotId").asString();
        approveFinished(a,true);
        command(warehouse,"/sales-lines/"+line+"/shipments",shipment(2,finishedA,location,"60"));

        command(warehouse,"/executions/"+b+"/reservations",Map.of("lines",List.of(
                Map.of("lotId",mixA,"locationId",location,"quantity","15"),
                Map.of("lotId",mixB,"locationId",location,"quantity","25"))));
        var mixedReservations=run(b).get("reservations");
        for(String quantity:List.of("15","25")) {
            var reservation=find(mixedReservations,"remaining",quantity);
            command(warehouse,"/executions/"+b+"/reservations/"+id(reservation)+"/issue",Map.of("quantity",quantity));
        }
        var issued=run(b).get("issues").findValues("id");
        command(warehouse,"/executions/"+b+"/issues/"+issued.getFirst().asString()+"/return",Map.of("version",1,"quantity","5"));
        String restored=rawLot("REMAKE-X");
        var position=details(warehouse,"/inventory/balances?size=100");
        for(var balance:position) {
            if(balance.get("lotId").asString().equals(mixB)&&balance.get("onHand").asString().equals("5")) restored=mixB;
        }
        command(warehouse,"/executions/"+b+"/reservations",Map.of("lines",List.of(Map.of("lotId",restored,"locationId",location,"quantity","5"))));
        var reissued=run(b).get("reservations");
        for(var reservation:reissued) {
            if(reservation.get("remaining").asString().equals("5")) {
                command(warehouse,"/executions/"+b+"/reservations/"+id(reservation)+"/issue",Map.of("quantity","5"));
            }
        }
        runProduct(b,cutting,bending,location,"40");
        String finishedB=run(b).get("finishedLotId").asString();
        approveFinished(b,false);
        assertThat(details(warehouse,"/work-queue/shipping").get("items").findValuesAsString("id")).doesNotContain(order);
        assertFailure(warehouse.submit(factory+"/sales-lines/"+line+"/shipments",shipment(3,finishedB,location,"40"),UUID.randomUUID()),
                409,"LOT_NOT_RELEASED");
        assertThat(find(details(planner,"/work-orders?size=100"),"id",work).get("allocated").asString()).isEqualTo("100");
        var reports=find(details(inspector,"/final-inspections?size=100"),"executionId",b);
        String finalPath="/final-inspections/"+id(reports);
        command(inspector,finalPath+"/request-scrap",Map.of("version",3,"reason","整批判定不可恢复"));
        String queue="/work-queue/finalInspection";
        var scrapTask=find(details(qualityApproval,queue).get("items"),"id",id(reports));
        assertThat(scrapTask.get("state").asString()).isEqualTo("SCRAP_PENDING");
        assertThat(details(inspector,queue).get("items").findValuesAsString("id")).doesNotContain(id(reports));
        assertThat(find(details(planner,"/work-orders?size=100"),"id",work).get("allocated").asString()).isEqualTo("100");
        command(qualityApproval,finalPath+"/approve-scrap",Map.of("version",4));
        assertThat(details(qualityApproval,queue).get("items").findValuesAsString("id")).doesNotContain(id(reports));
        var updatedWork=find(details(planner,"/work-orders?size=100"),"id",work);
        assertThat(updatedWork.get("allocated").asString()).isEqualTo("60");
        var trace=details(warehouse,"/trace/lot/"+finishedB+"?forward=false").get("nodes");
        assertThat(trace.findValuesAsString("lotId")).contains(mixA,mixB);
        assertThat(find(trace,"id",finishedB).get("state").asString()).isEqualTo("SCRAPPED");
        assertThat(details(sales,"/sales-orders/"+order).get("lines").get(0).get("shipped").asString()).isEqualTo("60");

        String replacement=execution(work,updatedWork.get("version").asInt(),"40");
        var demand=run(replacement).get("demand").get(0);
        assertThat(demand.get("required").asString()).isEqualTo("40");
        assertThat(demand.get("shortage").asString()).isEqualTo("40");
        String supplement=purchase(supplier,raw,line,"40");
        String restLine=id(details(warehouse,"/purchase-orders/"+supplement).get("lines").get(0));
        receive(supplement,restLine,location,2,"REMAKE-EXTRA","40");
        incoming("REMAKE-EXTRA","40","0");
        reserveIssue(replacement,rawLot("REMAKE-EXTRA"),location,"40");
        runProduct(replacement,cutting,bending,location,"40");
        approveFinished(replacement,true);
        String finished=run(replacement).get("finishedLotId").asString();
        var stockApproval=worker(admin,"manufacturing-stock-approval","INVENTORY_APPROVER");
        String balance="/inventory/balances?lotId="+finished;
        String counts="/inventory/counts";
        String stale=command(warehouse,counts,Map.of("lotId",finished,"locationId",location,
                "version",details(warehouse,balance).get(0).get("version").asLong(),"observed","35"));
        command(warehouse,"/sales-lines/"+line+"/shipments",shipment(3,finished,location,"5"));
        assertFailure(stockApproval.submit(factory+counts+"/"+stale+"/approve",Map.of("version",1),UUID.randomUUID()),
                409,"COUNT_BASELINE_CHANGED");
        command(stockApproval,counts+"/"+stale+"/return",Map.of("version",1,"reason","发货后重盘"));
        String loss=command(warehouse,counts,Map.of("lotId",finished,"locationId",location,
                "version",details(warehouse,balance).get(0).get("version").asLong(),"observed","30"));
        assertThat(run(replacement).get("releasedQuota").asString()).isEqualTo("0");
        var approvalKey=UUID.randomUUID();
        for(int i=0;i<2;i++) {
            var response=stockApproval.submit(factory+counts+"/"+loss+"/approve",Map.of("version",1),approvalKey);
            assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        }
        assertThat(run(replacement).get("releasedQuota").asString()).isEqualTo("5");
        assertThat(details(warehouse,balance).get(0).get("onHand").asString()).isEqualTo("30");
        var afterLoss=find(details(planner,"/work-orders?size=100"),"id",work);
        assertThat(afterLoss.get("allocated").asString()).isEqualTo("95");
        String makeup=execution(work,afterLoss.get("version").asInt(),"5");
        String additional=purchase(supplier,raw,line,"5");
        receive(additional,id(details(warehouse,"/purchase-orders/"+additional).get("lines").get(0)),location,2,"REMAKE-LOSS","5");
        incoming("REMAKE-LOSS","5","0");
        reserveIssue(makeup,rawLot("REMAKE-LOSS"),location,"5");
        runProduct(makeup,cutting,bending,location,"5");
        approveFinished(makeup,true);
        command(warehouse,"/sales-lines/"+line+"/shipments",shipment(4,finished,location,"30"));
        command(warehouse,"/sales-lines/"+line+"/shipments",shipment(5,run(makeup).get("finishedLotId").asString(),location,"5"));
        assertThat(details(sales,"/sales-orders/"+order).get("state").asString()).isEqualTo("SHIPPED");
    }

    private static void runProduct(String run,String cutter,String bender,String location,String quantity) {
        book(step(run,0),cutter,OffsetDateTime.now(ZoneOffset.UTC).minusSeconds(1),Integer.parseInt(quantity));
        start(run,0);
        for(var issue:run(run).get("issues")) {
            if(!issue.get("remaining").asString().equals("0")) {
                command(operator,"/executions/"+run+"/issues/"+id(issue)+"/consume",
                        Map.of("version",issue.get("version").asLong(),"quantity",issue.get("remaining").asString()));
            }
        }
        reportComplete(run,0,quantity);processSecond(run,bender,quantity);finish(run,location);
    }

    private static String rawLot(String supplierLot) {
        var report=find(details(inspector,"/inspections?size=100"),"supplierLot",supplierLot);
        String lot=report.get("lotId").asString();
        var trace=details(warehouse,"/inventory/lots/"+lot);
        if(!trace.get("state").asString().equals("SPLIT")) return lot;
        return id(find(trace.get("children"),"state","RELEASED"));
    }

    private static Browser worker(Browser admin,String username,String role) {
        admin.write("POST",factory+"/members",internal(username,role),201);
        return loginFixture(username,false);
    }
    private static String create(Browser actor,String path,Object value) {return id(body(actor.write("POST",factory+path,value,200)));}
    private static String command(Browser actor,String path,Object value) {
        var response=actor.submit(factory+path,value,UUID.randomUUID());
        assertThat(response.statusCode()).as(path+" "+response.body()).isEqualTo(200);
        return id(body(response));
    }
    private static JsonNode details(Browser actor,String path) {
        var response=actor.get(factory+path);
        assertThat(response.statusCode()).as(path+" "+response.body()).isEqualTo(200);
        return body(response);
    }
    private static String id(JsonNode row){return row.get("id").asString();}
    private static String device(String code,String capability){
        return create(planner,"/production/catalog/devices",Map.of("code",code,"name",code,"enabled",true,"capabilities",List.of(capability),
                "shifts",IntStream.rangeClosed(1,7).mapToObj(day->Map.of("weekday",day,"start","00:00","end","23:59")).toList()));
    }
    private static Map<String,Object> stepDefinition(String operation){return Map.of("operationId",operation,"setupMinutes",0,"unitMinutes",1);}
    private static String setup(String kind,Map<String,Object> input){
        var endpoint="/production/catalog/"+kind;
        var id=create(planner,endpoint,input);
        command(planner,endpoint+"/"+id+"/publish",Map.of("version",1));
        return id;
    }
    private static String purchase(String supplier,String material,String demand,String qty){
        var app=create(buyer,"/purchase-applications",Map.of("supplierId",supplier,"demandLineId",demand,"currency","CNY",
                "reason",qty.equals("110")?"百件需求加购十件":"报废后安排补料",
                "lines",List.of(Map.of("materialId",material,"quantity",qty,"unitPrice","10"))));
        String target="/purchase-applications/"+app;
        command(buyer,target+"/submit",Map.of("version",1));command(purchaseApproval,target+"/approve",Map.of("version",2));
        var po=command(buyer,target+"/order",Map.of("version",3));command(buyer,"/purchase-orders/"+po+"/send",Map.of("version",1));return po;
    }
    private static String receive(String po,String line,String location,int version,String lot,String amount){
        return command(warehouse,"/purchase-orders/"+po+"/receipts",Map.of("version",version,
                "lines",List.of(Map.of("orderLineId",line,"locationId",location,"supplierLot",lot,"quantity",amount))));
    }
    private static void incoming(String lot,String good,String bad){
        var record=find(details(inspector,"/inspections"),"supplierLot",lot);
        String path="/inspections/"+id(record);
        command(inspector,path+"/submit",Map.of("version",1,"released",good,"isolated",bad,"evidence","合成来料检验"));
        command(qualityApproval,path+"/approve",Map.of("version",2));
    }
    private static String execution(String work,int version,String target){
        return command(planner,"/work-orders/"+work+"/executions",Map.of("version",version,"quantity",target));
    }
    private static JsonNode run(String id){return details(planner,"/executions/"+id);}
    private static JsonNode step(String run,int index){return run(run).get("steps").get(index);}
    private static void book(JsonNode step,String device,OffsetDateTime start,int minutes){
        command(planner,"/production-steps/"+id(step)+"/book",booking(step,device,start,minutes));
    }
    private static Map<String,Object> booking(JsonNode step,String device,OffsetDateTime start,int minutes){
        return Map.of("version",step.get("version").asLong(),"deviceId",device,"start",start.toString(),"end",start.plusMinutes(minutes).toString());
    }
    private static void competeForStock(String first,String second,String lot,String location) throws Exception {
        var other=worker(admin,"manufacturing-warehouse-second","WAREHOUSE");
        var request=Map.of("lines",List.of(Map.of("lotId",lot,"locationId",location,"quantity","40")));
        String balance="/inventory/balances?lotId="+lot+"&locationId="+location;
        assertThat(details(warehouse,balance).get(0).get("available").asString()).isEqualTo("60");
        var attempts=race(
                ()->warehouse.submit(factory+"/executions/"+first+"/reservations",request,UUID.randomUUID()),
                ()->other.submit(factory+"/executions/"+second+"/reservations",request,UUID.randomUUID()));
        assertThat(attempts.stream().map(response->response.statusCode())).containsExactlyInAnyOrder(200,409);
        boolean firstWon=attempts.getFirst().statusCode()==200;
        String winner=firstWon?first:second;
        String loser=firstWon?second:first;
        assertFailure(attempts.get(firstWon?1:0),409,"INSUFFICIENT_STOCK");
        assertThat(run(loser).get("reservations").size()).isZero();
        assertThat(run(winner).get("reservations").findValuesAsString("remaining")).containsExactly("40");
        assertThat(details(warehouse,balance).get(0).get("available").asString()).isEqualTo("20");
        command(warehouse,"/executions/"+winner+"/release-reservations",Map.of());
        assertThat(run(winner).get("reservations").findValuesAsString("remaining")).containsExactly("0");
        assertThat(details(warehouse,balance).get(0).get("available").asString()).isEqualTo("60");
    }

    private static void reserveIssue(String run,String lot,String location,String qty){
        command(warehouse,"/executions/"+run+"/reservations",Map.of("lines",List.of(Map.of("lotId",lot,"locationId",location,"quantity",qty))));
        String reservation=id(find(run(run).get("reservations"),"remaining",qty));
        command(warehouse,"/executions/"+run+"/reservations/"+reservation+"/issue",Map.of("quantity",qty));
    }
    private static void start(String run,int index){
        var item=step(run,index);
        command(operator,"/production-steps/"+id(item)+"/start",Map.of("version",item.get("version").asLong()));
    }
    private static void reportComplete(String run,int index,String amount){
        var item=step(run,index);
        String path="/production-steps/"+id(item);
        command(operator,path+"/report",Map.of("version",item.get("version").asLong(),"good",amount,"bad","0"));
        command(operator,path+"/complete",Map.of("version",item.get("version").asLong()+1));
    }
    private static void processSecond(String run,String device,String amount){
        var finished=OffsetDateTime.parse(step(run,0).get("finishedAt").asString());
        book(step(run,1),device,finished.plus(1,ChronoUnit.MILLIS),Integer.parseInt(amount));
        start(run,1);
        reportComplete(run,1,amount);
    }
    private static String finish(String run,String location){
        command(operator,"/executions/"+run+"/finish",Map.of("version",run(run).get("version").asLong(),"locationId",location));
        return run(run).get("finishedLotId").asString();
    }
    private static void approveFinished(String execution,boolean good){
        var row=find(details(inspector,"/final-inspections"),"executionId",execution);
        String path="/final-inspections/"+id(row);
        command(inspector,path+"/submit",Map.of("version",1,"passed",good,"evidence","合成终检结果"));
        command(qualityApproval,path+"/approve",Map.of("version",2));
    }
    private static Map<String,Object> shipment(int version,String lot,String location,String qty){
        return Map.of("version",version,"lines",List.of(Map.of("lotId",lot,"locationId",location,"quantity",qty)));
    }
    private static JsonNode find(JsonNode list,String key,String expected){
        for(var row:list)if(row.path(key).asString("").equals(expected))return row;
        throw new AssertionError("Missing record for " + expected);
    }
}
