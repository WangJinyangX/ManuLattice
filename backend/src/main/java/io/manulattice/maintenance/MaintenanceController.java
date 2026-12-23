package io.manulattice.maintenance;

import io.manulattice.http.ApiError;
import io.manulattice.maintenance.MaintenanceService.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.util.UUID;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/factories/{factory}/maintenance")
public class MaintenanceController {
    private final MaintenanceService service;

    MaintenanceController(MaintenanceService service) {
        this.service=service;
    }

    @GetMapping
    public Object tasks(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,
                        @RequestParam(defaultValue="0") @Min(0) int offset) {
        return service.tasks(factory,UUID.fromString(actor),offset);
    }

    @GetMapping("/{task}")
    public Object task(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID task) {
        return service.task(factory,UUID.fromString(actor),task);
    }

    @PostMapping
    public Object create(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,
                         @RequestHeader("Idempotency-Key") UUID key,@Valid @RequestBody NewTask input,HttpServletRequest request) {
        return service.create(factory,UUID.fromString(actor),key,input,ApiError.requestId(request));
    }

    @PostMapping("/{task}/{action:claim|complete}")
    public Object transition(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID task,
                             @PathVariable String action,@RequestHeader("Idempotency-Key") UUID key,@Valid @RequestBody TaskAction input,
                             HttpServletRequest request) {
        return service.transition(factory,UUID.fromString(actor),task,action,key,input,ApiError.requestId(request));
    }

    @GetMapping("/{task}/downtime")
    public Object intervals(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID task) {
        return service.intervals(factory,UUID.fromString(actor),task);
    }

    @PostMapping("/{task}/downtime")
    public Object stop(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID task,
                       @RequestHeader("Idempotency-Key") UUID key,@Valid @RequestBody Stop input,HttpServletRequest request) {
        return service.stop(factory,UUID.fromString(actor),task,key,input,ApiError.requestId(request));
    }

    @PostMapping("/downtime/{id}/resume")
    public Object resume(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID id,
                         @RequestHeader("Idempotency-Key") UUID key,@Valid @RequestBody TaskAction input,HttpServletRequest request) {
        return service.resume(factory,UUID.fromString(actor),id,key,input,ApiError.requestId(request));
    }

    @GetMapping("/downtime/{id}/impact")
    public Object impact(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID id) {
        return service.impact(factory,UUID.fromString(actor),id);
    }

    @PostMapping("/{task}/spares")
    public Object spares(@AuthenticationPrincipal(expression="username") String actor,@PathVariable UUID factory,@PathVariable UUID task,
                         @RequestHeader("Idempotency-Key") UUID key,@Valid @RequestBody Spare input,HttpServletRequest request) {
        return service.spares(factory,UUID.fromString(actor),task,key,input,ApiError.requestId(request));
    }
}
