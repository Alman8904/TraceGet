package com.traceget.controller;

import com.traceget.dto.AssessmentIdentityRequest;
import com.traceget.dto.AssessmentIdentityResponse;
import com.traceget.service.IdentityManagementService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/targets/{targetId}/assessments")
public class AssessmentIdentityController {
    private final IdentityManagementService service;

    public AssessmentIdentityController(IdentityManagementService service) {
        this.service = service;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public AssessmentIdentityResponse create(@PathVariable UUID targetId) {
        return service.createAssessment(targetId);
    }

    @GetMapping("/{assessmentId}/identities")
    public AssessmentIdentityResponse get(
            @PathVariable UUID targetId, @PathVariable UUID assessmentId) {
        return service.getAssessmentIdentities(targetId, assessmentId);
    }

    @PutMapping("/{assessmentId}/identities")
    public AssessmentIdentityResponse assign(
            @PathVariable UUID targetId,
            @PathVariable UUID assessmentId,
            @Valid @RequestBody AssessmentIdentityRequest request) {
        return service.assignAssessmentIdentities(
                targetId, assessmentId, request.identityIds());
    }
}
