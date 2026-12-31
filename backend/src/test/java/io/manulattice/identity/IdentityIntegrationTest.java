package io.manulattice.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.manulattice.ManuLattice;
import io.manulattice.http.ApiException;
import io.manulattice.inventory.ledger.StockLedger;
import io.manulattice.operations.BusinessCommands;
import java.net.CookieManager;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.flywaydb.core.Flyway;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.postgresql.util.PSQLException;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.JdbcTransactionManager;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.DockerClientFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

class IdentityIntegrationTest {
    private static final String OPS = "ops-fixture-41fca";
    private static final String MIGRATION = "migration-fixture-41fca";
    private static final String APPLICATION = "application-fixture-41fca";
    private static final String ADMIN_PASSWORD = "admin-fixture-41fca";
    private static final String MEMBER_PASSWORD = "member-fixture-41fca";
    private static final String DATABASE_IMAGE = System.getenv("MANULATTICE_DB_IMAGE");
    private static final String DATABASE_IMAGE_ID = System.getenv("MANULATTICE_DB_IMAGE_ID");
    private static final PostgreSQLContainer database = new PostgreSQLContainer(databaseImage())
            .withImagePullPolicy(name -> false)
            .withDatabaseName("manulattice").withUsername("manulattice_ops").withPassword(OPS);

    private static DockerImageName databaseImage() {
        if (DATABASE_IMAGE == null || !DATABASE_IMAGE.matches("manulattice-db:[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
                || DATABASE_IMAGE_ID == null || !DATABASE_IMAGE_ID.matches("sha256:[0-9a-f]{64}")) {
            throw new IllegalStateException("Prepare and scan the local DB with scripts/prepare-db.mjs before Maven verify");
        }
        return DockerImageName.parse(DATABASE_IMAGE).asCompatibleSubstituteFor("postgres");
    }
    private static final JsonMapper json = JsonMapper.builder().build();
    private static ServletWebServerApplicationContext app;
    private static JdbcTemplate migrationDb;
    private static JdbcTemplate runtimeDb;

    static javax.sql.DataSource isolatedRuntimeSource() { return runtimeDb.getDataSource(); }
    static io.manulattice.production.OrderFulfillment isolatedOrderFulfillment() { return app.getBean(io.manulattice.production.OrderFulfillment.class); }
    private static String baseUrl;
    private static String east;
    private static String west;

    @BeforeAll
    static void start() throws Exception {
        start(Map.of());
    }

    static void start(Map<String,Object> extraConfiguration) throws Exception {
        PreparedDatabase.requireReceipt(Path.of(".."), DATABASE_IMAGE, DATABASE_IMAGE_ID);
        var local = DockerClientFactory.instance().client().inspectImageCmd(DATABASE_IMAGE).exec();
        assertThat(local.getId()).isEqualTo(DATABASE_IMAGE_ID);
        database.start();
        var running = DockerClientFactory.instance().client().inspectContainerCmd(database.getContainerId()).exec();
        assertThat(running.getImageId()).isEqualTo(DATABASE_IMAGE_ID);
        var roles = Path.of("../deploy/postgres/db-roles.sql").toAbsolutePath();
        assertThat(Files.isRegularFile(roles)).isTrue();
        database.copyFileToContainer(MountableFile.forHostPath(roles), "/tmp/db-roles.sql");
        var initialized = database.execInContainer("env", "MIGRATE_PASSWORD=" + MIGRATION,
                "APP_PASSWORD=" + APPLICATION, "psql", "-X", "-U", "manulattice_ops", "-d", "manulattice",
                "-v", "ON_ERROR_STOP=1", "-f", "/tmp/db-roles.sql");
        assertThat(initialized.getExitCode()).as(initialized.getStderr()).isZero();

        var migration = dataSource("manulattice_migrate", MIGRATION);
        Flyway.configure().dataSource(migration).defaultSchema("app").createSchemas(false).target("1").load().migrate();
        migrationDb = new JdbcTemplate(migration);
        runtimeDb = new JdbcTemplate(dataSource("manulattice_app", APPLICATION));
        var transaction = new TransactionTemplate(new JdbcTransactionManager(migration));
        transaction.executeWithoutResult(status -> {
            InstallationCommand.bootstrap(migrationDb, "east", "东厂", "Asia/Shanghai", "east-admin", ADMIN_PASSWORD);
            InstallationCommand.bootstrap(migrationDb, "west", "西厂", "Asia/Shanghai", "west-admin", ADMIN_PASSWORD);
        });
        east = factoryId("east");
        west = factoryId("west");
        Flyway.configure().dataSource(migration).defaultSchema("app").createSchemas(false).load().migrate();
        assertThat(factoryId("east")).isEqualTo(east);

        var spring = new SpringApplication(ManuLattice.class);
        var configuration=new java.util.HashMap<>(extraConfiguration);
        configuration.put("spring.datasource.url",jdbcUrl());
        configuration.put("spring.datasource.username","manulattice_app");
        configuration.putIfAbsent("agent.enabled",false);
        configuration.put("spring.datasource.password",APPLICATION);
        spring.addInitializers(context -> context.getEnvironment().getPropertySources().addFirst(
                new org.springframework.core.env.MapPropertySource("integration-fixture",configuration)));
        app = (ServletWebServerApplicationContext) spring.run("--server.address=127.0.0.1", "--server.port=0");
        var connected=app.getBean(JdbcTemplate.class);
        assertThat(connected.queryForObject("SELECT current_user",String.class)).isEqualTo("manulattice_app");
        assertThat(connected.queryForList("SELECT id::text FROM factory",String.class)).containsExactlyInAnyOrder(east,west);
        baseUrl = "http://127.0.0.1:" + app.getWebServer().getPort();
    }

    @AfterAll
    static void stop() {
        if (app != null) {
            app.close();
        }
        database.stop();
    }

    static Map<String,List<String>> productionSnapshot() {
        var state=new java.util.LinkedHashMap<String,List<String>>();
        for(String table:List.of("sales_line","execution_batch","stock_balance","stock_movement","stock_lot","shipment","incoming_inspection")) {
            state.put(table,runtimeDb.queryForList("SELECT row_to_json(t)::text FROM "+table+" t ORDER BY 1",String.class));
        }
        return state;
    }

    @Test
    void failedBootstrapRollsBackFactoryAndAccount() {
        var tx = new TransactionTemplate(new JdbcTransactionManager(migrationDb.getDataSource()));
        tx.executeWithoutResult(status -> {
            InstallationCommand.bootstrap(migrationDb,"rollback","回滚厂","Asia/Shanghai","rollback-admin",ADMIN_PASSWORD);
            assertThat(factoryId("rollback")).isNotBlank();
            status.setRollbackOnly();
        });
        assertThat(migrationDb.queryForObject("SELECT count(*) FROM factory WHERE code='rollback'",Long.class)).isZero();
        assertThat(migrationDb.queryForObject("SELECT count(*) FROM account WHERE username='rollback-admin'",Long.class)).isZero();
    }

    @Test
    void installationIsIdempotentAndRuntimeRoleCannotEditHistoryOrSchema() {
        var transaction = new TransactionTemplate(new JdbcTransactionManager(migrationDb.getDataSource()));
        transaction.executeWithoutResult(status -> {
            assertThat(InstallationCommand.bootstrap(migrationDb, "east", "东厂", "Asia/Shanghai",
                    "east-admin", "changed-fixture-41fca")).isEqualTo("Already initialized: east");
        });
        assertThatThrownBy(() -> transaction.executeWithoutResult(status -> InstallationCommand.bootstrap(
                migrationDb, "east", "东厂改名", "Asia/Shanghai", "east-admin", ADMIN_PASSWORD)))
                .isInstanceOf(IllegalStateException.class);
        assertThat(new Browser().login("east-admin", ADMIN_PASSWORD).statusCode()).isEqualTo(204);
        assertDatabaseDenied(() -> runtimeDb.queryForObject("SELECT count(*) FROM installation", Long.class));
        assertDatabaseDenied(() -> runtimeDb.update("UPDATE audit_event SET action = 'MODIFIED'"));
        assertDatabaseDenied(() -> runtimeDb.update("DELETE FROM audit_event"));
        assertDatabaseDenied(() -> runtimeDb.execute("CREATE TABLE app.should_not_exist(id int)"));
    }

    @Test
    void separatesFactoryRolesAndAppliesRevocationToAnExistingSession() {
        var eastAdmin = login("east-admin");
        var westAdmin = login("west-admin");
        assertFailure(eastAdmin.get(factory("invalid-uuid") + "/workspace"), 400, "INVALID_INPUT");
        assertFailure(eastAdmin.get(factory(west) + "/workspace"), 404, "NOT_FOUND");
        var member = body(eastAdmin.write("POST", factory(east) + "/members",
                internal("line-member", "OPERATOR", "QUALITY_APPROVER"), 201));
        var id = member.get("id").asString();
        westAdmin.write("POST", factory(west) + "/members/link",
                Map.of("username", "line-member", "roles", new String[]{"IDENTITY_ADMIN"}), 201);

        var worker = new Browser();
        assertFailure(worker.get("/api/v1/session/me"), 401, "SESSION_REQUIRED");
        assertThat(worker.login("line-member", MEMBER_PASSWORD).statusCode()).isEqualTo(204);
        assertThat(body(worker.get("/api/v1/session/me")).get("factories").size()).isEqualTo(2);
        assertFailure(worker.get(factory(east) + "/members"), 403, "ACTION_FORBIDDEN");
        assertFailure(worker.write("POST", factory(east) + "/members",
                internal("forged-member", "IDENTITY_ADMIN"), 403), 403, "ACTION_FORBIDDEN");
        assertThat(worker.get(factory(west) + "/members").statusCode()).isEqualTo(200);
        assertFailure(westAdmin.send("PUT", factory(west) + "/members/" + id, "{}", false),
                403, "CSRF_INVALID");
        assertFailure(westAdmin.send("PUT", factory(west) + "/members/" + id,
                json.writeValueAsString(Map.of("version", 2, "active", false, "roles", new String[]{})), true),
                409, "MEMBERSHIP_VERSION_CONFLICT");
        westAdmin.write("PUT", factory(west) + "/members/" + id,
                Map.of("version", 1, "active", false, "roles", new String[]{}), 200);
        assertFailure(worker.get(factory(west) + "/members"), 404, "NOT_FOUND");
        assertThat(body(worker.get("/api/v1/session/me")).get("factories").size()).isEqualTo(1);
        var audit = body(westAdmin.get(factory(west) + "/audit"));
        assertThat(audit.findValuesAsString("action")).containsExactly("MEMBER_REVOKED", "MEMBER_LINKED", "FACTORY_INITIALIZED");
        assertThat(worker.send("POST", "/api/v1/session/logout", null, true).statusCode()).isEqualTo(204);
        assertFailure(worker.get("/api/v1/session/me"), 401, "SESSION_REQUIRED");
    }

    @Test
    void limitsLoginAndRejectsCrossFactorySupplierSubjects() {
        var browser = new Browser();
        for (int attempt = 0; attempt < 10; attempt++) {
            assertFailure(browser.login("no-such-user", MEMBER_PASSWORD), 401, "INVALID_CREDENTIALS");
        }
        assertFailure(browser.login("no-such-user", MEMBER_PASSWORD), 429, "LOGIN_THROTTLED");
        assertThat(browser.get("/internal/ready").statusCode()).isEqualTo(200);

        var supplierId = UUID.randomUUID();
        migrationDb.update("INSERT INTO supplier(factory_id, id, code, name) VALUES (?, ?, ?, ?)",
                UUID.fromString(east), supplierId, "supplier-1", "合成供应商");
        var command = Map.of("username", "supplier-user", "password", MEMBER_PASSWORD, "subjectType", "SUPPLIER",
                "supplierId", supplierId, "roles", new String[]{"SUPPLIER"});
        var westAdmin = login("west-admin");
        assertFailure(westAdmin.write("POST", factory(west) + "/members", command, 404), 404, "NOT_FOUND");
        var eastAdmin = login("east-admin");
        eastAdmin.write("POST", factory(east) + "/members", command, 201);
        var supplier = new Browser();
        assertThat(supplier.login("supplier-user", MEMBER_PASSWORD).statusCode()).isEqualTo(204);
        var actions = body(supplier.get(factory(east) + "/workspace")).get("allowedActions");
        assertThat(actions.size()).isEqualTo(2);
        assertThat(List.of(actions.get(0).asString(),actions.get(1).asString()))
                .containsExactlyInAnyOrder("SUPPLIER_ORDERS","CORRECTION_REPLY");
        assertFailure(supplier.get(factory(east) + "/members"), 403, "ACTION_FORBIDDEN");
        assertFailure(supplier.get(factory(west) + "/workspace"), 404, "NOT_FOUND");
    }

    @Test
    void receivesInspectsAndCountsRealInventoryWithSeparationAndConcurrency() throws Exception {
        var admin = login("east-admin");
        var buyer = worker(admin,"buyer-stage2", "PURCHASER", "PURCHASE_APPROVER");
        var approval = worker(admin,"purchase-review-stage2", "PURCHASE_APPROVER");
        var warehouse = worker(admin,"warehouse-stage2", "WAREHOUSE", "INVENTORY_APPROVER");
        var secondWarehouse = worker(admin,"warehouse-second-stage2", "WAREHOUSE");
        var stockApproval = worker(admin,"stock-review-stage2", "INVENTORY_APPROVER");
        var inspector = worker(admin,"inspector-stage2", "QUALITY_INSPECTOR", "QUALITY_APPROVER");
        var iqcApproval = worker(admin,"iqc-review-stage2", "QUALITY_APPROVER");
        var supplier = create(buyer, "/master/suppliers", Map.of("code","SUP-STAGE2","name","合成甲厂"));
        var otherSupplier = create(buyer, "/master/suppliers", Map.of("code","OTHER-STAGE2","name","合成乙厂"));
        var vendor = vendor(admin,"vendor-stage2",supplier);
        var other = vendor(admin,"other-vendor-stage2",otherSupplier);
        var material = create(buyer,"/master/materials",Map.of("code","BILLET-STAGE2","name","钢坯","unit","件"));
        var depot = create(buyer,"/master/warehouses",Map.of("code","DEPOT-STAGE2","name","东仓"));
        var source = create(buyer,"/master/locations",Map.of("code","A-STAGE2","name","东入库","warehouseId",depot));
        var destination = create(buyer,"/master/locations",Map.of("code","B-STAGE2","name","东周转","warehouseId",depot));
        var spec = create(buyer,"/master/specs", Map.of("materialId",material,"criteria","钢坯表面无开裂"));
        business(buyer,"/master/specs/"+spec+"/publish",Map.of("version",1));

        String order = sentOrder(buyer,approval,supplier,material,"110",vendor,other);
        var lines = body(warehouse.get(factory(east)+"/purchase-orders/"+order)).get("lines");
        String line = lines.get(0).get("id").asString();
        String receive = "/purchase-orders/"+order+"/receipts";
        var over = Map.of("version",2,"lines",List.of(
                delivery(line,source,"BAD-A","60"), delivery(line,source,"BAD-B","60")));
        assertFailure(warehouse.submit(factory(east)+receive,over,UUID.randomUUID()),409,"ORDER_QUANTITY_EXCEEDED");
        UUID firstKey = UUID.randomUUID();
        var invalidLocation = Map.of("version",2,"lines",List.of(delivery(line,source,"SHOULD-ROLL-BACK","20"),
                delivery(line,UUID.randomUUID().toString(),"INVALID-LOCATION","20")));
        assertFailure(warehouse.submit(factory(east)+receive,invalidLocation,firstKey),404,"NOT_FOUND");
        var afterFailure = body(warehouse.get(factory(east)+"/purchase-orders/"+order));
        assertThat(afterFailure.get("receipts").size()).isZero();
        assertThat(afterFailure.get("lines").get(0).get("received").asString()).isEqualTo("0");
        var firstDelivery = Map.of("version",2,"lines",List.of(delivery(line,source,"FIRST-STAGE2","60")));
        var first = warehouse.submit(factory(east)+receive,firstDelivery,firstKey);
        assertThat(first.statusCode()).as(first.body()).isEqualTo(200);
        assertThat(body(warehouse.submit(factory(east)+receive,firstDelivery,firstKey))).isEqualTo(body(first));
        assertFailure(warehouse.submit(factory(east)+receive,Map.of("version",2,"lines",
                List.of(delivery(line,source,"OTHER-INTENT","60"))),firstKey),409,"IDEMPOTENCY_CONFLICT");
        var report = incoming(inspector,"FIRST-STAGE2");
        String lot = report.get("lotId").asString();
        String reportPath = "/inspections/"+report.get("id").asString();
        var pending = balance(warehouse,lot,source);
        assertThat(pending.get("onHand").asString()).isEqualTo("60");
        assertThat(pending.get("available").asString()).isEqualTo("0");
        assertFailure(warehouse.submit(factory(east)+"/inventory/transfers",
                Map.of("lotId",lot,"sourceId",source,"destinationId",destination,"quantity","1"),UUID.randomUUID()),
                409,"LOT_NOT_RELEASED");
        business(inspector,reportPath+"/submit",Map.of("version",1,"released","60","isolated","0","evidence","首批全合格"));
        assertFailure(inspector.submit(factory(east)+reportPath+"/approve",Map.of("version",2),UUID.randomUUID()),409,"SELF_APPROVAL");
        business(iqcApproval,reportPath+"/approve",Map.of("version",2));
        assertFailure(warehouse.submit(factory(east)+"/receipts/"+body(first).get("id").asString()+"/reverse",
                Map.of("version",1,"reason","已经完成审批的收货"),UUID.randomUUID()),409,"STATE_CONFLICT");

        var secondDelivery = Map.of("version",3,"lines",List.of(delivery(line,source,"SECOND-STAGE2","50")));
        // A genuinely locked order must reject this command without writing or blind retries,
        // even when the PostgreSQL driver does not classify SQLSTATE 55P03 as a Spring lock exception.
        try (var hold=runtimeDb.getDataSource().getConnection()) {
            hold.setAutoCommit(false);
            try (var q=hold.prepareStatement("SELECT id FROM purchase_order WHERE factory_id=? AND id=? FOR UPDATE")) {
                q.setObject(1,UUID.fromString(east)); q.setObject(2,UUID.fromString(order));
                try(var rows=q.executeQuery()) { assertThat(rows.next()).isTrue(); }
                assertFailure(warehouse.submit(factory(east)+receive,secondDelivery,UUID.randomUUID()),409,"RESOURCE_BUSY");
            } finally { hold.rollback(); }
        }
        var competing = race(() -> warehouse.submit(factory(east)+receive,secondDelivery,UUID.randomUUID()),
                () -> secondWarehouse.submit(factory(east)+receive,secondDelivery,UUID.randomUUID()));
        assertThat(competing.stream().map(HttpResponse::statusCode)).containsExactlyInAnyOrder(200,409);
        var orderResult = body(warehouse.get(factory(east)+"/purchase-orders/"+order));
        assertThat(orderResult.get("state").asString()).isEqualTo("RECEIVED");
        assertThat(orderResult.get("lines").get(0).get("received").asString()).isEqualTo("110");
        assertThat(orderResult.get("receipts").size()).isEqualTo(2);
        var secondReport = incoming(inspector,"SECOND-STAGE2");
        String secondReportPath = "/inspections/"+secondReport.get("id").asString();
        business(buyer,"/master/specs/"+spec+"/disable",Map.of("version",2));
        business(inspector,secondReportPath+"/submit",Map.of("version",1,"released","40","isolated","10","evidence","隔离十件"));
        business(iqcApproval,secondReportPath+"/approve",Map.of("version",2));

        var parent = body(warehouse.get(factory(east)+"/inventory/lots/"+secondReport.get("lotId").asString()));
        assertThat(parent.get("state").asString()).isEqualTo("SPLIT");
        assertThat(parent.get("children").findValuesAsString("state")).containsExactlyInAnyOrder("RELEASED","ISOLATED");
        assertThat(balance(warehouse,parent.get("id").asString(),source).get("onHand").asString()).isEqualTo("0");
        var totals = body(warehouse.get(factory(east)+"/inventory/balances?size=100"));
        assertThat(quantities(totals,"RELEASED","available")).isEqualTo(100);
        assertThat(quantities(totals,"ISOLATED","onHand")).isEqualTo(10);
        assertThat(vendor.get(factory(east)+"/purchase-orders/"+order).statusCode()).isEqualTo(200);
        assertFailure(other.get(factory(east)+"/purchase-orders/"+order),404,"NOT_FOUND");
        var investigation=Map.of("scenario","QUALITY","targetId",parent.get("id").asString());
        var disabled=inspector.submit(factory(east)+"/investigations",investigation,UUID.randomUUID());
        assertThat(disabled.statusCode()).isEqualTo(200);
        assertThat(body(disabled).get("status").asString()).isEqualTo("UNAVAILABLE");
        assertFailure(other.submit(factory(east)+"/investigations",investigation,UUID.randomUUID()),403,"ACTION_FORBIDDEN");

        Map<String,Object> countData = Map.of("lotId",lot,"locationId",source,
                "version",balance(warehouse,lot,source).get("version").asLong(),"observed","58");
        String count = business(warehouse,"/inventory/counts",countData);
        var transfer = business(warehouse,"/inventory/transfers",Map.of("lotId",lot,"sourceId",source,
                "destinationId",destination,"quantity","5"));
        assertFailure(stockApproval.submit(factory(east)+"/inventory/counts/"+count+"/approve",Map.of("version",1),UUID.randomUUID()),
                409,"COUNT_BASELINE_CHANGED");
        business(warehouse,"/inventory/transfers/"+transfer+"/reverse",Map.of());
        assertThat(balance(warehouse,lot,source).get("onHand").asString()).isEqualTo("60");
        var actor = UUID.fromString(body(warehouse.get("/api/v1/session/me")).get("id").asString());
        var otherActor = UUID.fromString(body(secondWarehouse.get("/api/v1/session/me")).get("id").asString());
        UUID factory = UUID.fromString(east);
        UUID batch = UUID.fromString(lot);
        UUID position = UUID.fromString(source);
        var reservations = race(() -> reserveFixture(factory,actor,batch,position),
                () -> reserveFixture(factory,otherActor,batch,position));
        assertThat(reservations).containsExactlyInAnyOrder("OK","INSUFFICIENT_STOCK");
        assertThat(balance(warehouse,lot,source).get("available").asString()).isEqualTo("20");
        long baseline = balance(warehouse,lot,source).get("version").asLong();
        var surplus = business(warehouse,"/inventory/counts",Map.of("lotId",lot,"locationId",source,"version",baseline,"observed","61"));
        business(stockApproval,"/inventory/counts/"+surplus+"/approve",Map.of("version",1));
        assertThat(balance(warehouse,lot,source).get("onHand").asString()).isEqualTo("60");
        var loss = business(warehouse,"/inventory/counts",Map.of("lotId",lot,"locationId",source,"version",baseline,"observed","58"));
        assertFailure(warehouse.submit(factory(east)+"/inventory/counts/"+loss+"/approve",Map.of("version",1),UUID.randomUUID()),
                409,"SELF_APPROVAL");
        business(stockApproval,"/inventory/counts/"+loss+"/approve",Map.of("version",1));
        assertThat(balance(warehouse,lot,source).get("available").asString()).isEqualTo("18");
        assertDatabaseDenied(() -> runtimeDb.update("DELETE FROM stock_movement"));

        var nextSpec = create(buyer,"/master/specs",Map.of("materialId",material,"criteria","第二版合成检验要求"));
        business(buyer,"/master/specs/"+nextSpec+"/publish",Map.of("version",1));
        var cancelledOrder = sentOrder(buyer,approval,supplier,material,"10",vendor,other);
        String cancelledPath = "/purchase-orders/"+cancelledOrder;
        var cancellableLine = body(warehouse.get(factory(east)+cancelledPath)).get("lines").get(0).get("id").asString();
        var candidate = business(warehouse,cancelledPath+"/receipts",
                Map.of("version",2,"lines",List.of(delivery(cancellableLine,source,"REVERSIBLE-STAGE2","5"))));
        String reversibleLot = incoming(inspector,"REVERSIBLE-STAGE2").get("lotId").asString();
        business(buyer,cancelledPath+"/close",Map.of("version",3,"reason","取消未收余额"));
        business(warehouse,"/receipts/"+candidate+"/reverse",Map.of("version",1,"reason","更正未提交的入库"));
        var closed = body(warehouse.get(factory(east)+cancelledPath));
        assertThat(closed.get("state").asString()).isEqualTo("CLOSED");
        assertThat(closed.get("lines").get(0).get("received").asString()).isEqualTo("0");
        var corrected = balance(warehouse,reversibleLot,source);
        assertThat(corrected.get("state").asString()).isEqualTo("REVERSED");
        assertThat(corrected.get("onHand").asString()).isEqualTo("0");
    }

    private static String sentOrder(Browser buyer, Browser approval, String supplier, String material, String qty,
                                    Browser vendor, Browser other) throws Exception {
        var application = create(buyer,"/purchase-applications",Map.of("supplierId",supplier,"currency","CNY",
                "reason","合成样板加购十件","lines",List.of(Map.of("materialId",material,"quantity",qty,"unitPrice","10"))));
        var target = "/purchase-applications/"+application;
        business(buyer,target+"/submit",Map.of("version",1));
        assertFailure(buyer.submit(factory(east)+target+"/approve",Map.of("version",2),UUID.randomUUID()),409,"SELF_APPROVAL");
        business(approval,target+"/approve",Map.of("version",2));
        var orders = race(() -> buyer.submit(factory(east)+target+"/order",Map.of("version",3),UUID.randomUUID()),
                () -> buyer.submit(factory(east)+target+"/order",Map.of("version",3),UUID.randomUUID()));
        assertThat(orders.stream().map(HttpResponse::statusCode)).containsExactlyInAnyOrder(200,409);
        var order = body(orders.stream().filter(response -> response.statusCode()==200).findFirst().orElseThrow())
                .get("id").asString();
        assertFailure(vendor.get(factory(east)+"/purchase-orders/"+order),404,"NOT_FOUND");
        business(buyer,"/purchase-orders/"+order+"/send",Map.of("version",1));
        assertThat(body(other.get(factory(east)+"/purchase-orders")).size()).isZero();
        return order;
    }

    private static long quantities(JsonNode rows,String state,String column) {
        long total = 0;
        for (JsonNode row : rows) {
            if (row.get("state").asString().equals(state)) total += Long.parseLong(row.get(column).asString());
        }
        return total;
    }

    // This stock-count fixture has no execution or frozen BOM required by MaterialFlow.
    private static String reserveFixture(UUID factory, UUID actor, UUID lot, UUID position) {
        var tx = new TransactionTemplate(app.getBean(PlatformTransactionManager.class));
        var stock = app.getBean(StockLedger.class);
        var commands = app.getBean(BusinessCommands.class);
        try {
            tx.executeWithoutResult(status -> {
                var scope = app.getBean(FactoryAuthorization.class).require(factory, actor, true, IdentityTypes.Role.WAREHOUSE);
                UUID demand = UUID.randomUUID();
                commands.once(scope, "reserve-stock", UUID.randomUUID(), List.of(demand, lot, position, 40), () -> {
                    stock.requireReleased(stock.lockLot(factory, lot));
                    UUID reservation = UUID.randomUUID();
                    stock.post(factory, lot, position, demand, reservation, "RESERVE", 0, 40, null);
                    app.getBean(JdbcTemplate.class).update("""
                            INSERT INTO stock_reservation(factory_id,id,lot_id,location_id,demand_id,quantity)
                            VALUES (?,?,?,?,?,40)
                            """, factory, reservation, lot, position, demand);
                    return commands.audit(scope, "STOCK_RESERVED", reservation, 1, UUID.randomUUID(), Map.of("demandId", demand));
                });
            });
            return "OK";
        } catch (ApiException error) {
            return error.code();
        }
    }

    static <T> List<T> race(Callable<T> first, Callable<T> second) throws Exception {
        var start = new CyclicBarrier(2);
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            var left = pool.submit(() -> { start.await(5,TimeUnit.SECONDS); return first.call(); });
            var right = pool.submit(() -> { start.await(5,TimeUnit.SECONDS); return second.call(); });
            return List.of(left.get(15,TimeUnit.SECONDS),right.get(15,TimeUnit.SECONDS));
        }
    }

    private static Map<String,String> delivery(String line,String location,String lot,String qty) {
        return Map.of("orderLineId",line,"locationId",location,"supplierLot",lot,"quantity",qty);
    }

    private static JsonNode incoming(Browser browser,String lot) {
        for (JsonNode item : body(browser.get(factory(east)+"/inspections?size=100"))) {
            if (item.get("supplierLot").asString().equals(lot)) return item;
        }
        throw new AssertionError("Missing inspection for " + lot);
    }

    private static JsonNode balance(Browser browser,String lot,String location) {
        for (JsonNode item : body(browser.get(factory(east)+"/inventory/balances?size=100"))) {
            if (item.get("lotId").asString().equals(lot) && item.get("locationId").asString().equals(location)) return item;
        }
        throw new AssertionError("Missing lot balance for " + lot);
    }

    private static Browser worker(Browser admin,String username,String... roles) {
        admin.write("POST",factory(east)+"/members",internal(username,roles),201);
        var browser = new Browser();
        assertThat(browser.login(username,MEMBER_PASSWORD).statusCode()).isEqualTo(204);
        return browser;
    }

    private static Browser vendor(Browser admin,String username,String supplier) {
        admin.write("POST",factory(east)+"/members",Map.of("username",username,"password",MEMBER_PASSWORD,
                "subjectType","SUPPLIER","supplierId",supplier,"roles",List.of("SUPPLIER")),201);
        var browser = new Browser();
        assertThat(browser.login(username,MEMBER_PASSWORD).statusCode()).isEqualTo(204);
        return browser;
    }

    private static String create(Browser actor,String path,Object command) {
        return body(actor.write("POST",factory(east)+path,command,200)).get("id").asString();
    }

    private static String business(Browser actor,String path,Object command) {
        var response = actor.submit(factory(east)+path,command,UUID.randomUUID());
        assertThat(response.statusCode()).as(path + " " + response.body()).isEqualTo(200);
        return body(response).get("id").asString();
    }

    private static PGSimpleDataSource dataSource(String username, String password) {
        var source = new PGSimpleDataSource();
        source.setUrl(jdbcUrl());
        source.setUser(username);
        source.setPassword(password);
        return source;
    }

    private static String jdbcUrl() {
        return database.getJdbcUrl() + "&currentSchema=app";
    }

    private static String factoryId(String code) {
        return migrationDb.queryForObject("SELECT id FROM factory WHERE code = ?", UUID.class, code).toString();
    }

    static String bootstrapFixture(String code, String name, String zone, String username) {
        var tx = new TransactionTemplate(new JdbcTransactionManager(migrationDb.getDataSource()));
        tx.executeWithoutResult(status -> InstallationCommand.bootstrap(migrationDb,code,name,zone,username,ADMIN_PASSWORD));
        return factoryId(code);
    }

    static Browser loginFixture(String username, boolean admin) {
        var browser = new Browser();
        assertThat(browser.login(username,admin?ADMIN_PASSWORD:MEMBER_PASSWORD).statusCode()).isEqualTo(204);
        return browser;
    }

    private static String factory(String id) {
        return "/api/v1/factories/" + id;
    }

    private static Browser login(String name) {
        var browser = new Browser();
        assertThat(browser.login(name, ADMIN_PASSWORD).statusCode()).isEqualTo(204);
        return browser;
    }

    static Map<String, Object> internal(String user, String... roles) {
        return Map.of("username", user, "password", MEMBER_PASSWORD, "subjectType", "INTERNAL", "roles", roles);
    }

    static JsonNode body(HttpResponse<String> response) {
        return json.readTree(response.body());
    }

    static void assertFailure(HttpResponse<String> response, int status, String code) {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(status);
        assertThat(body(response).get("code").asString()).isEqualTo(code);
        assertThat(body(response).get("requestId").asString()).isEqualTo(response.headers().firstValue("X-Request-Id").orElseThrow());
    }

    private static void assertDatabaseDenied(ThrowingCallable operation) {
        assertThatThrownBy(operation).isInstanceOf(DataAccessException.class).rootCause()
                .isInstanceOfSatisfying(PSQLException.class, error -> assertThat(error.getSQLState()).isEqualTo("42501"));
    }

    static class Browser {
        private final HttpClient http = HttpClient.newBuilder().cookieHandler(new CookieManager())
                .connectTimeout(Duration.ofSeconds(5)).build();

        HttpResponse<String> get(String path) {
            return send("GET", path, null, false);
        }

        HttpResponse<String> login(String username, String password) {
            return send("POST", "/api/v1/session/login", "username=" + username + "&password="
                    + URLEncoder.encode(password, StandardCharsets.UTF_8), true);
        }

        HttpResponse<String> write(String method, String path, Object data, int expected) {
            var response = send(method, path, json.writeValueAsString(data), true);
            assertThat(response.statusCode()).as(response.body()).isEqualTo(expected);
            return response;
        }

        HttpResponse<String> send(String method, String path, String data, boolean csrf) {
            return send(method,path,data,csrf,null);
        }

        HttpResponse<String> submit(String path,Object body,UUID key) {
            return send("POST",path,json.writeValueAsString(body),true,key);
        }

        HttpResponse<String> send(String method, String path, String data, boolean csrf, UUID key) {
            var request = HttpRequest.newBuilder(URI.create(baseUrl + path)).timeout(Duration.ofSeconds(10));
            if (key != null) request.header("Idempotency-Key",key.toString());
            if (csrf) {
                var token = body(get("/api/v1/session/csrf"));
                request.header(token.get("headerName").asString(), token.get("token").asString());
            }
            if (data != null) {
                request.header("Content-Type", path.endsWith("/login")
                        ? "application/x-www-form-urlencoded" : "application/json");
            }
            try {
                return http.send(request.method(method, data == null ? HttpRequest.BodyPublishers.noBody()
                                : HttpRequest.BodyPublishers.ofString(data)).build(),
                        HttpResponse.BodyHandlers.ofString());
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
                throw new AssertionError(error);
            } catch (java.io.IOException error) {
                throw new AssertionError(error);
            }
        }
    }
}
