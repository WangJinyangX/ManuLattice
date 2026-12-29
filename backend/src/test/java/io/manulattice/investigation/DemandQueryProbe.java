package io.manulattice.investigation;

import io.manulattice.production.OrderFulfillment;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.sql.DataSource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DelegatingDataSource;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import static org.assertj.core.api.Assertions.assertThat;

/** Real SQL on the same isolated, quiescent fixture. Counts prepared/created JDBC statements, not estimates. */
public final class DemandQueryProbe {
    private DemandQueryProbe() {}
    public static void verify(DataSource delegate, OrderFulfillment oldContract, UUID factory, UUID bom, UUID work,
                              int runCount, int reservedCount, UUID withheld) {
        int unallocated=64-runCount;
        var calls=new AtomicInteger();
        var measured=new DelegatingDataSource(delegate) {
            @Override public Connection getConnection() throws SQLException {
                Connection real=super.getConnection();
                return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),new Class<?>[]{Connection.class},
                        (proxy,method,args)->{
                            if(List.of("prepareStatement","prepareCall","createStatement").contains(method.getName())) calls.incrementAndGet();
                            try {return method.invoke(real,args);} catch(InvocationTargetException ex) {throw ex.getCause();}
                        });
            }
        };
        var jdbc=new JdbcTemplate(measured);
        var tx=new TransactionTemplate(new DataSourceTransactionManager(measured));
        tx.setReadOnly(true);tx.setIsolationLevel(TransactionDefinition.ISOLATION_REPEATABLE_READ);
        var newer=tx.execute(status->{
            calls.set(0);
            long start=System.nanoTime();
            var actual=DeliveryMaterialDemand.summarize(jdbc,factory,bom,work,unallocated);
            var elapsed=System.nanoTime()-start;
            assertThat(calls.get()).as("material calculation must not add per-run/per-material SQL").isEqualTo(1);
            assertThat(actual).hasSize(1);
            var row=actual.getFirst();
            assertThat(row.get("required")).isEqualTo(Integer.toString(64-reservedCount));
            assertThat(row.get("available")).isEqualTo(Integer.toString(63-reservedCount));
            assertThat(row.get("shortage")).isEqualTo("1");
            return elapsed;
        });
        // Replay v0.4.3's 30-run caller, using its actual unchanged production demand method.
        // No business commands run between the captures. Only the material path is compared.
        var baseline=new JdbcTemplate(delegate);
        var display=baseline.queryForList("SELECT id,number,version,target,state,rework_lot_id FROM execution_batch WHERE factory_id=? AND work_order_id=? AND state IN ('PLANNED','RUNNING') ORDER BY number,id LIMIT 31",factory,work);
        var cappedRuns=display.stream().limit(30).filter(row->row.get("rework_lot_id")==null).toList();
        if(runCount==31) assertThat(display.get(30).get("id")).isEqualTo(withheld);
        if(runCount>=31) assertThat(cappedRuns).noneMatch(row->row.get("id").equals(withheld));
        long start=System.nanoTime();
        var contributions=new java.util.ArrayList<Map<String,Object>>();
        if(unallocated>0) contributions.addAll(oldContract.demand(factory,bom,unallocated,null));
        for(var row:cappedRuns) contributions.addAll(oldContract.demand(factory,bom,((Number)row.get("target")).longValue(),(UUID)row.get("id")));
        long oldSum=contributions.stream().mapToLong(c->Long.parseLong((String)c.get("remaining"))).sum();
        long oldLack=Math.max(0,oldSum-(63-reservedCount));
        assertThat(oldLack).as("frozen 30-run baseline actually misses the 31st shortage").isEqualTo(runCount>30?0:1);
        System.out.printf("delivery material comparison: runs=%d oldCalls=%d oldMs=%d oldShortage=%d newSql=1 newMs=%d newShortage=1%n",
                runCount,cappedRuns.size()+(unallocated>0?1:0),TimeUnit.NANOSECONDS.toMillis(System.nanoTime()-start),
                oldLack,TimeUnit.NANOSECONDS.toMillis(newer));
    }
}
