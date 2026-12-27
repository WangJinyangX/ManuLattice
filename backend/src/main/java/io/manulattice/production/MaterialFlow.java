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
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
class MaterialFlow {
    private final JdbcTemplate jdbc;
    private final BusinessData data;
    private final FactoryAuthorization access;
    private final BusinessCommands commands;
    private final StockLedger stock;
    private final ProductionRuns runs;

    MaterialFlow(JdbcTemplate jdbc, BusinessData data, FactoryAuthorization access, BusinessCommands commands,
                 StockLedger stock, ProductionRuns runs) {
        this.jdbc=jdbc; this.data=data; this.access=access; this.commands=commands; this.stock=stock; this.runs=runs;
    }

    @Transactional
    public Receipt reserve(UUID factory,UUID actor,UUID run,UUID key,Reserve input,UUID request) {
        var scope=access.require(factory,actor,true,WAREHOUSE);
        var normalized=input.lines().stream().map(item->new Allocation(item.lotId(),item.locationId(),
                quantity(item.quantity(),false))).toList();
        return commands.once(scope,"allocate-production-stock",key,List.of(run,normalized),()->{
            var locked=runs.lockRun(factory,run);
            requireOpen(locked);
            runs.requireNoPendingException(factory,run);
            var lots=new TreeMap<UUID,StockLedger.Lot>();
            normalized.stream().map(Allocation::lot).distinct().sorted().forEach(id->{
                var lot=stock.lockLot(factory,id); stock.requireReleased(lot); lots.put(id,lot);
            });
            var quantities=new TreeMap<UUID,Long>();
            normalized.forEach(item->quantities.merge(lots.get(item.lot()).material(),item.quantity(),(a,b)->add(a,b)));
            quantities.forEach((material,amount)->{
                var component=jdbc.queryForList("SELECT units FROM bom_component WHERE factory_id=? AND bom_id=? AND material_id=?",
                        Long.class,factory,id(locked.work(),"bom_id"),material).stream().findFirst().orElseThrow(
                        ()->ApiException.conflict("MATERIAL_OUTSIDE_BOM","批次物料不在冻结 BOM 中。"));
                long required=OrderFulfillment.multiply(number(locked.run(),"target"),component);
                var committed=jdbc.queryForObject("""
                        SELECT (SELECT coalesce(sum(r.quantity-r.issued-r.released),0) FROM stock_reservation r
                            JOIN stock_lot l ON (r.factory_id,r.lot_id)=(l.factory_id,l.id)
                            WHERE r.factory_id=? AND r.execution_id=? AND l.material_id=?)
                            +(SELECT coalesce(sum(i.issued-i.returned),0) FROM material_issue i
                            JOIN stock_lot l ON (i.factory_id,i.lot_id)=(l.factory_id,l.id)
                            WHERE i.factory_id=? AND i.execution_id=? AND l.material_id=?)
                        """,Long.class,factory,run,material,factory,run,material);
                if(amount>required-committed) throw ApiException.conflict("EXCEEDS_BOM_REQUIREMENT","预留超过执行批剩余需求。");
            });
            var ordered=normalized.stream().sorted(java.util.Comparator.comparing(Allocation::lot).thenComparing(Allocation::location)).toList();
            var byBalance=new java.util.LinkedHashMap<List<UUID>,Long>();
            ordered.forEach(item->byBalance.merge(List.of(item.lot(),item.location()),item.quantity(),(a,b)->add(a,b)));
            byBalance.forEach((ids,amount)->{
                var balance=stock.balance(factory,ids.getFirst(),ids.getLast());
                if(amount>balance.onHand()-balance.reserved()) throw ApiException.conflict("INSUFFICIENT_STOCK","整组预留的可用量不足。");
            });
            for(var item:ordered) {
                UUID reservation=UUID.randomUUID();
                stock.post(factory,item.lot(),item.location(),run,reservation,"PRODUCTION_RESERVE",0,item.quantity(),null);
                jdbc.update("""
                        INSERT INTO stock_reservation(factory_id,id,lot_id,location_id,demand_id,quantity,execution_id)
                        VALUES (?,?,?,?,?,?,?)
                        """,factory,reservation,item.lot(),item.location(),run,item.quantity(),run);
            }
            return commands.audit(scope,"MATERIAL_RESERVED",run,number(locked.run(),"version"),request,Map.of("lines",ordered.size()));
        });
    }

    @Transactional
    public Receipt release(UUID factory,UUID actor,UUID run,UUID key,UUID request) {
        var scope=access.require(factory,actor,true,WAREHOUSE);
        return commands.once(scope,"release-execution-material",key,run,()->{
            var locked=runs.lockRun(factory,run); requireOpen(locked);
            runs.releaseReservations(factory,run);
            return commands.audit(scope,"EXECUTION_RESERVATIONS_RELEASED",run,number(locked.run(),"version"),request,Map.of());
        });
    }

    @Transactional
    public Receipt issue(UUID factory,UUID actor,UUID run,UUID reservation,UUID key,Quantity input,UUID request) {
        var scope=access.require(factory,actor,true,WAREHOUSE);
        long amount=quantity(input.quantity(),false);
        return commands.once(scope,"issue-execution-material",key,List.of(run,reservation,amount),()->{
            var locked=runs.lockRun(factory,run); requireOpen(locked);
            runs.requireNoPendingException(factory,run);
            var row=data.require("SELECT * FROM stock_reservation WHERE factory_id=? AND id=? AND execution_id=?",factory,reservation,run);
            UUID lotId=id(row,"lot_id"), location=id(row,"location_id");
            stock.requireReleased(stock.lockLot(factory,lotId));
            stock.balance(factory,lotId,location);
            var current=data.require("SELECT quantity,issued,released FROM stock_reservation WHERE factory_id=? AND id=? FOR UPDATE",factory,reservation);
            if(amount>number(current,"quantity")-number(current,"issued")-number(current,"released")) {
                throw ApiException.conflict("RESERVATION_EXCEEDED","领料量超过当前执行批预留。");
            }
            UUID issue=UUID.randomUUID();
            stock.post(factory,lotId,location,run,issue,"MATERIAL_ISSUE",-amount,-amount,reservation);
            jdbc.update("UPDATE stock_reservation SET issued=issued+? WHERE factory_id=? AND id=?",amount,factory,reservation);
            jdbc.update("""
                    INSERT INTO material_issue(factory_id,id,execution_id,reservation_id,lot_id,location_id,issued)
                    VALUES (?,?,?,?,?,?,?)
                    """,factory,issue,run,reservation,lotId,location,amount);
            return commands.audit(scope,"MATERIAL_ISSUED",issue,1,request,Map.of("executionId",run,"quantity",input.quantity()));
        });
    }

    @Transactional
    public Receipt changeIssue(UUID factory,UUID actor,UUID run,UUID issue,UUID key,IssueChange input,boolean consume,UUID request) {
        var scope=access.require(factory,actor,true,consume?OPERATOR:WAREHOUSE);
        long amount=quantity(input.quantity(),false);
        return commands.once(scope,consume?"consume-issued-material":"return-issued-material",key,List.of(run,issue,input.version(),amount),()->{
            var locked=runs.lockRun(factory,run); requireOpen(locked);
            if(consume) {
                state(locked.run(),"RUNNING");
                runs.requireNoPendingException(factory,run);
            }
            var pointer=data.require("SELECT lot_id,location_id FROM material_issue WHERE factory_id=? AND id=? AND execution_id=?",factory,issue,run);
            UUID location=id(pointer,"location_id");
            var lot=stock.lockLot(factory,id(pointer,"lot_id"));
            if(consume) stock.requireReleased(lot);
            else stock.balance(factory,lot.id(),location);
            var row=data.require("SELECT * FROM material_issue WHERE factory_id=? AND id=? AND execution_id=? FOR UPDATE",factory,issue,run);
            version(row,input.version());
            if(amount>number(row,"issued")-number(row,"consumed")-number(row,"returned")) {
                throw ApiException.conflict("LINE_MATERIAL_EXCEEDED","实耗或退料量超过该领料行未耗余额。");
            }
            UUID event=UUID.randomUUID();
            if(consume) {
                jdbc.update("INSERT INTO material_usage(factory_id,id,execution_id,issue_id,lot_id,quantity) VALUES (?,?,?,?,?,?)",
                        factory,event,run,issue,lot.id(),amount);
                jdbc.update("UPDATE material_issue SET consumed=consumed+?,version=version+1 WHERE factory_id=? AND id=?",amount,factory,issue);
            } else {
                stock.post(factory,lot.id(),location,run,event,"MATERIAL_RETURN",amount,0,issue);
                jdbc.update("UPDATE material_issue SET returned=returned+?,version=version+1 WHERE factory_id=? AND id=?",amount,factory,issue);
            }
            return commands.audit(scope,consume?"MATERIAL_CONSUMED":"MATERIAL_RETURNED",issue,input.version()+1,request,
                    Map.of("quantity",input.quantity(),"eventId",event));
        });
    }

    void requireReady(UUID factory,UUID run,UUID bom,long target) {
        var lots=jdbc.queryForList("""
                SELECT DISTINCT lot_id FROM material_issue WHERE factory_id=? AND execution_id=? AND issued>returned
                """,UUID.class,factory,run);
        lots.stream().sorted().forEach(lot->stock.lockLot(factory,lot));
        jdbc.queryForList("SELECT id FROM material_issue WHERE factory_id=? AND execution_id=? ORDER BY id FOR UPDATE",UUID.class,factory,run);
        var parts=jdbc.queryForList("""
                SELECT c.units,(SELECT coalesce(sum(i.issued-i.returned),0)::bigint FROM material_issue i
                    JOIN stock_lot l ON (i.factory_id,i.lot_id)=(l.factory_id,l.id)
                    WHERE i.factory_id=c.factory_id AND i.execution_id=? AND l.material_id=c.material_id AND l.state='RELEASED') AS issued
                FROM bom_component c WHERE c.factory_id=? AND c.bom_id=?
                """,run,factory,bom);
        if(parts.stream().anyMatch(part->number(part,"issued")<OrderFulfillment.multiply(target,number(part,"units")))) {
            throw ApiException.conflict("EXECUTION_SHORT_OF_MATERIAL","执行批的可用线边料未齐套。");
        }
    }

    long supportedInput(UUID factory,UUID run,UUID bom) {
        var value=jdbc.queryForObject("""
                SELECT min((SELECT coalesce(sum(i.consumed),0)::bigint FROM material_issue i
                    JOIN stock_lot l ON (i.factory_id,i.lot_id)=(l.factory_id,l.id)
                    WHERE i.factory_id=c.factory_id AND i.execution_id=? AND l.material_id=c.material_id)/c.units)
                FROM bom_component c WHERE c.factory_id=? AND c.bom_id=?
                """,Long.class,run,factory,bom);
        return value;
    }

    private static void requireOpen(ProductionRuns.LockedRun run) {
        if(run.run().get("rework_lot_id")!=null) {
            throw ApiException.conflict("REWORK_EXTRA_MATERIAL_FORBIDDEN","返工仅使用批准的原成品批，不能追加投入。");
        }
        if(!List.of("PLANNED","RUNNING").contains(run.run().get("state"))) {
            throw ApiException.conflict("EXECUTION_NOT_OPEN","执行批当前不可操作线边物料。");
        }
    }

    record Reserve(@NotEmpty @Size(max=100) List<@NotNull @Valid ReserveLine> lines) {}
    record ReserveLine(@NotNull UUID lotId,@NotNull UUID locationId,@NotNull @Size(max=19) String quantity) {}
    record Quantity(@NotNull @Size(max=19) String quantity) {}
    record IssueChange(@Min(1) long version,@NotNull @Size(max=19) String quantity) {}
    private record Allocation(UUID lot,UUID location,long quantity) {}
}
