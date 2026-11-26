package com.traceget.controller;

import com.traceget.dto.AssessmentResponse;
import com.traceget.dto.AssessmentStartRequest;
import com.traceget.dto.DashboardResponse;
import com.traceget.dto.EvidenceResponse;
import com.traceget.dto.FindingResponse;
import com.traceget.dto.FindingStatusRequest;
import com.traceget.dto.TestExecutionResponse;
import com.traceget.service.AssessmentService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
public class AssessmentController {
    private final AssessmentService assessments;

    public AssessmentController(AssessmentService assessments) {
        this.assessments = assessments;
    }

    @GetMapping("/dashboard")
    public DashboardResponse dashboard() {
        return assessments.dashboard();
    }

    @GetMapping("/assessments")
    public List<AssessmentResponse> list() {
        return assessments.list();
    }

    @GetMapping("/targets/{targetId}/assessments/history")
    public List<AssessmentResponse> targetHistory(@PathVariable UUID targetId) {
        return assessments.listByTarget(targetId);
    }

    @PostMapping("/assessments")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public AssessmentResponse start(@Valid @RequestBody AssessmentStartRequest request) {
        return assessments.start(request);
    }

    @GetMapping("/assessments/{id}")
    public AssessmentResponse get(@PathVariable UUID id) {
        return assessments.get(id);
    }

    @PostMapping("/assessments/{id}/cancel")
    public AssessmentResponse cancel(@PathVariable UUID id) {
        return assessments.cancel(id);
    }

    @GetMapping("/assessments/{id}/executions")
    public List<TestExecutionResponse> executions(@PathVariable UUID id) {
        return assessments.executions(id);
    }

    @GetMapping("/assessments/{id}/findings")
    public List<FindingResponse> findings(@PathVariable UUID id) {
        return assessments.findings(id);
    }

    @GetMapping("/findings/{id}")
    public FindingResponse finding(@PathVariable UUID id) {
        return assessments.finding(id);
    }

    @PatchMapping("/findings/{id}/status")
    public FindingResponse updateFindingStatus(
            @PathVariable UUID id,
            @Valid @RequestBody FindingStatusRequest request) {
        return assessments.updateFindingStatus(id, request);
    }

    @GetMapping("/findings/{id}/evidence")
    public List<EvidenceResponse> evidence(@PathVariable UUID id) {
        return assessments.evidence(id);
    }
}
