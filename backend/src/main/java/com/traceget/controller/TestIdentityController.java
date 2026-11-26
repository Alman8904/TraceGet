package com.traceget.controller;

import com.traceget.dto.AuthenticationProfileRequest;
import com.traceget.dto.AuthenticationProfileResponse;
import com.traceget.dto.AuthenticationTestResponse;
import com.traceget.dto.IdentityRoleAssignmentRequest;
import com.traceget.dto.TestIdentityCreateRequest;
import com.traceget.dto.TestIdentityRequest;
import com.traceget.dto.TestIdentityResponse;
import com.traceget.service.IdentityManagementService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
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
@RequestMapping("/api/v1/targets/{targetId}/identities")
public class TestIdentityController {
    private final IdentityManagementService service;

    public TestIdentityController(IdentityManagementService service) {
        this.service = service;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public TestIdentityResponse create(
            @PathVariable UUID targetId,
            @Valid @RequestBody TestIdentityCreateRequest request) {
        return service.createIdentity(targetId, request);
    }

    @GetMapping
    public List<TestIdentityResponse> list(@PathVariable UUID targetId) {
        return service.listIdentities(targetId);
    }

    @GetMapping("/{identityId}")
    public TestIdentityResponse get(
            @PathVariable UUID targetId, @PathVariable UUID identityId) {
        return service.getIdentity(targetId, identityId);
    }

    @PutMapping("/{identityId}")
    public TestIdentityResponse update(
            @PathVariable UUID targetId, @PathVariable UUID identityId,
            @Valid @RequestBody TestIdentityRequest request) {
        return service.updateIdentity(targetId, identityId, request);
    }

    @PutMapping("/{identityId}/role")
    public TestIdentityResponse assignRole(
            @PathVariable UUID targetId, @PathVariable UUID identityId,
            @Valid @RequestBody IdentityRoleAssignmentRequest request) {
        return service.assignRole(targetId, identityId, request);
    }

    @DeleteMapping("/{identityId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(
            @PathVariable UUID targetId, @PathVariable UUID identityId) {
        service.deleteIdentity(targetId, identityId);
    }

    @PutMapping("/{identityId}/authentication")
    public AuthenticationProfileResponse configureAuthentication(
            @PathVariable UUID targetId, @PathVariable UUID identityId,
            @Valid @RequestBody AuthenticationProfileRequest request) {
        return service.configureAuthentication(targetId, identityId, request);
    }

    @GetMapping("/{identityId}/authentication")
    public AuthenticationProfileResponse getAuthentication(
            @PathVariable UUID targetId, @PathVariable UUID identityId) {
        return service.getAuthentication(targetId, identityId);
    }

    @DeleteMapping("/{identityId}/authentication")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteAuthentication(
            @PathVariable UUID targetId, @PathVariable UUID identityId) {
        service.deleteAuthentication(targetId, identityId);
    }

    @PostMapping("/{identityId}/authentication/test")
    public AuthenticationTestResponse testAuthentication(
            @PathVariable UUID targetId, @PathVariable UUID identityId) {
        return service.testAuthentication(targetId, identityId);
    }
}
