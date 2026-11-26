package com.traceget.controller;

import com.traceget.dto.TargetApplicationRequest;
import com.traceget.dto.TargetApplicationResponse;
import com.traceget.service.IdentityManagementService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/targets")
public class TargetApplicationController {
    private final IdentityManagementService service;

    public TargetApplicationController(IdentityManagementService service) {
        this.service = service;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public TargetApplicationResponse create(
            @Valid @RequestBody TargetApplicationRequest request) {
        return service.createTarget(request);
    }

    @GetMapping
    public List<TargetApplicationResponse> list() {
        return service.listTargets();
    }

    @GetMapping("/{targetId}")
    public TargetApplicationResponse get(@PathVariable UUID targetId) {
        return service.getTarget(targetId);
    }

    @PutMapping("/{targetId}")
    public TargetApplicationResponse update(
            @PathVariable UUID targetId,
            @Valid @RequestBody TargetApplicationRequest request) {
        return service.updateTarget(targetId, request);
    }

    @DeleteMapping("/{targetId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable UUID targetId) {
        service.deleteTarget(targetId);
    }
}
