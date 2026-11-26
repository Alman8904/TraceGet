package com.traceget.service;

import com.traceget.common.AssessmentStatus;
import com.traceget.common.FindingStatus;
import com.traceget.common.IdentityStatus;
import com.traceget.dto.FindingStatusRequest;
import com.traceget.dto.AssessmentResponse;
import com.traceget.dto.AssessmentStartRequest;
import com.traceget.dto.DashboardResponse;
import com.traceget.dto.EvidenceResponse;
import com.traceget.dto.FindingResponse;
import com.traceget.dto.TestExecutionResponse;
import com.traceget.common.FindingSeverity;
import com.traceget.entity.TestExecutionEntity;
import com.traceget.entity.AssessmentEntity;
import com.traceget.entity.EvidenceEntity;
import com.traceget.entity.FindingEntity;
import com.traceget.entity.TargetApplicationEntity;
import com.traceget.entity.TestIdentityEntity;
import com.traceget.entity.TestResourceEntity;
import com.traceget.repository.AssessmentRepository;
import com.traceget.repository.EvidenceRepository;
import com.traceget.repository.FindingRepository;
import com.traceget.repository.TargetApplicationRepository;
import com.traceget.repository.TestIdentityRepository;
import com.traceget.repository.TestResourceRepository;
import com.traceget.repository.TestExecutionRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
public class AssessmentService {
    private final AssessmentRepository assessments;
    private final TargetApplicationRepository targets;
    private final TestIdentityRepository identities;
    private final TestResourceRepository resources;
    private final FindingRepository findings;
    private final EvidenceRepository evidence;
    private final TestExecutionRepository executions;
    private final AssessmentRunner runner;
    private final ObjectMapper objectMapper;

    public AssessmentService(AssessmentRepository assessments,
                             TargetApplicationRepository targets,
                             TestIdentityRepository identities,
                             TestResourceRepository resources,
                             FindingRepository findings,
                             EvidenceRepository evidence,
                             TestExecutionRepository executions,
                             AssessmentRunner runner,
                             ObjectMapper objectMapper) {
        this.assessments = assessments;
        this.targets = targets;
        this.identities = identities;
        this.resources = resources;
        this.findings = findings;
        this.evidence = evidence;
        this.executions = executions;
        this.runner = runner;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public AssessmentResponse start(AssessmentStartRequest request) {
        TargetApplicationEntity target = targets.findById(request.targetId())
                .orElseThrow(() -> new IllegalArgumentException("Target not found"));
        List<TestIdentityEntity> targetIdentities =
                identities.findAllByTargetApplication_Id(target.getId());
        Set<UUID> requestedIdentityIds = Set.copyOf(request.identityIds());
        if (requestedIdentityIds.size() != request.identityIds().size()) {
            throw new IllegalArgumentException("An identity may only be selected once");
        }
        Set<TestIdentityEntity> selectedIdentities = targetIdentities.stream()
                .filter(identity -> requestedIdentityIds.contains(identity.getId()))
                .collect(Collectors.toSet());
        if (selectedIdentities.size() != requestedIdentityIds.size()) {
            throw new IllegalArgumentException(
                    "Every selected identity must belong to the selected target");
        }
        if (selectedIdentities.stream()
                .anyMatch(identity -> identity.getStatus() != IdentityStatus.ACTIVE)) {
            throw new IllegalArgumentException("Disabled identities cannot be assessed");
        }
        List<TestResourceEntity> targetResources =
                resources.findAllByTargetApplication_Id(target.getId());
        Set<UUID> requestedResourceIds = Set.copyOf(request.resourceIds());
        if (requestedResourceIds.size() != request.resourceIds().size()) {
            throw new IllegalArgumentException("A resource may only be selected once");
        }
        Set<TestResourceEntity> selectedResources = targetResources.stream()
                .filter(resource -> requestedResourceIds.contains(resource.getId()))
                .collect(Collectors.toSet());
        if (selectedResources.size() != requestedResourceIds.size()) {
            throw new IllegalArgumentException(
                    "Every selected resource must belong to the selected target");
        }
        if (selectedResources.stream().anyMatch(resource -> resource.getOwner() == null
                || resource.getOwner().getStatus() != IdentityStatus.ACTIVE)) {
            throw new IllegalArgumentException(
                    "Every selected resource needs an active configured owner");
        }
        if (request.modules().stream().distinct().count() != request.modules().size()) {
            throw new IllegalArgumentException("A module may only be selected once");
        }
        AssessmentEntity assessment = assessments.save(
                new AssessmentEntity(AssessmentStatus.CREATED));
        assessment.configure(target, selectedIdentities, selectedResources,
                objectMapper.valueToTree(request.modules()));
        UUID assessmentId = assessment.getId();
        TransactionSynchronizationManager.registerSynchronization(
                new TransactionSynchronization() {
                    @Override
                    public void afterCommit() {
                        runner.submit(assessmentId);
                    }
                });
        return toResponse(assessment);
    }

    @Transactional(readOnly = true)
    public List<AssessmentResponse> list() {
        return assessments.findAllByOrderByCreatedAtDesc().stream()
                .map(this::toResponse).toList();
    }

    @Transactional(readOnly = true)
    public List<AssessmentResponse> listByTarget(UUID targetId) {
        if (!targets.existsById(targetId)) {
            throw new IllegalArgumentException("Target not found");
        }
        return assessments.findAllByTargetApplication_IdOrderByCreatedAtDesc(targetId)
                .stream().map(this::toResponse).toList();
    }

    @Transactional(readOnly = true)
    public AssessmentResponse get(UUID id) {
        return toResponse(assessments.findWithConfigurationById(id)
                .orElseThrow(() -> new IllegalArgumentException("Assessment not found")));
    }

    @Transactional
    public AssessmentResponse cancel(UUID id) {
        AssessmentEntity assessment = assessments.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Assessment not found"));
        if (assessment.getStatus() == AssessmentStatus.QUEUED) {
            runner.cancel(id);
            assessment.cancel();
        } else if (assessment.getStatus() == AssessmentStatus.RUNNING) {
            runner.cancel(id);
        }
        return toResponse(assessment);
    }

    @Transactional(readOnly = true)
    public List<FindingResponse> findings(UUID assessmentId) {
        if (!assessments.existsById(assessmentId)) {
            throw new IllegalArgumentException("Assessment not found");
        }
        return findings.findAllByAssessment_IdOrderByDiscoveredAtDesc(assessmentId)
                .stream().map(this::toFinding).toList();
    }

    @Transactional(readOnly = true)
    public FindingResponse finding(UUID findingId) {
        return findings.findById(findingId).map(this::toFinding)
                .orElseThrow(() -> new IllegalArgumentException("Finding not found"));
    }

    @Transactional
    public FindingResponse updateFindingStatus(UUID findingId, FindingStatusRequest request) {
        FindingEntity finding = findings.findById(findingId)
                .orElseThrow(() -> new IllegalArgumentException("Finding not found"));
        finding.setStatus(request.status());
        return toFinding(finding);
    }

    @Transactional(readOnly = true)
    public List<EvidenceResponse> evidence(UUID findingId) {
        if (!findings.existsById(findingId)) {
            throw new IllegalArgumentException("Finding not found");
        }
        return evidence.findAllByFinding_IdOrderByCapturedAt(findingId).stream()
                .map(this::toEvidence).toList();
    }

    @Transactional(readOnly = true)
    public List<TestExecutionResponse> executions(UUID assessmentId) {
        if (!assessments.existsById(assessmentId)) {
            throw new IllegalArgumentException("Assessment not found");
        }
        return executions.findAllByAssessment_IdOrderByStartedAt(assessmentId)
                .stream().map(this::toExecution).toList();
    }

    @Transactional(readOnly = true)
    public DashboardResponse dashboard() {
        List<AssessmentResponse> recent = assessments.findAllByOrderByCreatedAtDesc()
                .stream().limit(8).map(this::toResponse).toList();
        Map<String, Long> bySeverity = new java.util.LinkedHashMap<>();
        for (FindingSeverity severity : FindingSeverity.values()) {
            bySeverity.put(severity.name(), findings.countBySeverity(severity));
        }
        return new DashboardResponse(
                targets.count(), assessments.count(),
                assessments.countByStatus(AssessmentStatus.RUNNING),
                assessments.countByStatus(AssessmentStatus.COMPLETED),
                executions.count(),
                findings.countByStatus(FindingStatus.CONFIRMED),
                findings.countByStatus(FindingStatus.POTENTIAL), bySeverity, recent);
    }

    private AssessmentResponse toResponse(AssessmentEntity assessment) {
        List<String> modules = new java.util.ArrayList<>();
        if (assessment.getSelectedModules().isArray()) {
            assessment.getSelectedModules().forEach(value -> modules.add(value.asText()));
        }
        return new AssessmentResponse(
                assessment.getId(),
                assessment.getTargetApplication() == null
                        ? null : assessment.getTargetApplication().getId(),
                assessment.getTargetApplication() == null
                        ? null : assessment.getTargetApplication().getName(),
                assessment.getStatus(), modules,
                assessment.getProgressCompleted(), assessment.getProgressTotal(),
                assessment.getCurrentTest(), findings.countByAssessment_Id(assessment.getId()),
                assessment.getErrorSummary(), assessment.getCreatedAt(),
                assessment.getStartedAt(), assessment.getCompletedAt());
    }

    private FindingResponse toFinding(FindingEntity finding) {
        return new FindingResponse(
                finding.getId(), finding.getAssessment().getId(),
                finding.getCategory(), finding.getTitle(), finding.getAffectedEndpoint(),
                finding.getResource() == null ? null : finding.getResource().getId(),
                finding.getIdentity() == null ? null : finding.getIdentity().getId(),
                finding.getIdentity() == null ? null : finding.getIdentity().getName(),
                finding.getSeverity(), finding.getStatus(), finding.getConfidence(),
                finding.getExpectedBehavior(), finding.getActualBehavior(),
                finding.getExplanation(), finding.getPotentialImpact(),
                finding.getRemediation(), finding.getDiscoveredAt());
    }

    private EvidenceResponse toEvidence(EvidenceEntity item) {
        return new EvidenceResponse(item.getId(), item.getFinding().getId(),
                item.getSanitizedRequest(), item.getSanitizedResponse(),
                item.getResponseSha256(), item.getCapturedAt());
    }

    private TestExecutionResponse toExecution(TestExecutionEntity execution) {
        return new TestExecutionResponse(execution.getId(), execution.getModule(),
                execution.getStatus(), execution.getTestName(),
                execution.getStartedAt(), execution.getCompletedAt(),
                execution.getErrorSummary());
    }
}
