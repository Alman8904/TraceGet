package com.traceget.controller;

import com.traceget.dto.AccessPolicyRequest;
import com.traceget.dto.AccessPolicyResponse;
import com.traceget.dto.ResourceOwnerRequest;
import com.traceget.dto.TestResourceRequest;
import com.traceget.dto.TestResourceResponse;
import com.traceget.service.IdentityManagementService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/targets/{targetId}")
public class TestResourceController {
    private final IdentityManagementService service;

    public TestResourceController(IdentityManagementService service) {
        this.service = service;
    }

    @PostMapping("/resources")
    @ResponseStatus(HttpStatus.CREATED)
    public TestResourceResponse createResource(
            @PathVariable UUID targetId,
            @Valid @RequestBody TestResourceRequest request) {
        return service.createResource(targetId, request);
    }

    @GetMapping("/resources")
    public List<TestResourceResponse> listResources(@PathVariable UUID targetId) {
        return service.listResources(targetId);
    }

    @PutMapping("/resources/{resourceId}")
    public TestResourceResponse updateResource(
            @PathVariable UUID targetId, @PathVariable UUID resourceId,
            @Valid @RequestBody TestResourceRequest request) {
        return service.updateResource(targetId, resourceId, request);
    }

    @DeleteMapping("/resources/{resourceId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteResource(
            @PathVariable UUID targetId, @PathVariable UUID resourceId) {
        service.deleteResource(targetId, resourceId);
    }

    @PutMapping("/resources/{resourceId}/owner")
    public TestResourceResponse setOwner(
            @PathVariable UUID targetId, @PathVariable UUID resourceId,
            @RequestBody ResourceOwnerRequest request) {
        return service.setResourceOwner(
                targetId, resourceId, request.ownerIdentityId());
    }

    @PutMapping("/resources/{resourceId}/policies")
    public AccessPolicyResponse configurePolicy(
            @PathVariable UUID targetId, @PathVariable UUID resourceId,
            @Valid @RequestBody AccessPolicyRequest request) {
        return service.configurePolicy(targetId, resourceId, request);
    }

    @GetMapping("/resources/{resourceId}/policies")
    public List<AccessPolicyResponse> listPolicies(
            @PathVariable UUID targetId, @PathVariable UUID resourceId) {
        return service.listPolicies(targetId, resourceId);
    }
}
