package com.traceget.service;

import com.traceget.common.AssessmentStatus;
import com.traceget.common.TestExecutionStatus;
import com.traceget.entity.AssessmentEntity;
import com.traceget.entity.EvidenceEntity;
import com.traceget.entity.FindingEntity;
import com.traceget.entity.TestExecutionEntity;
import com.traceget.entity.TestIdentityEntity;
import com.traceget.entity.TestResourceEntity;
import com.traceget.repository.AssessmentRepository;
import com.traceget.repository.EvidenceRepository;
import com.traceget.repository.FindingRepository;
import com.traceget.repository.TestExecutionRepository;
import com.traceget.repository.TestIdentityRepository;
import com.traceget.repository.TestResourceRepository;
import com.traceget.testing.AssessmentObservation;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

@Service
public class AssessmentPersistenceService {
    private final AssessmentRepository assessments;
    private final TestIdentityRepository identities;
    private final TestResourceRepository resources;
    private final TestExecutionRepository executions;
    private final FindingRepository findings;
    private final EvidenceRepository evidence;

    public AssessmentPersistenceService(AssessmentRepository assessments,
                                        TestIdentityRepository identities,
                                        TestResourceRepository resources,
                                        TestExecutionRepository executions,
                                        FindingRepository findings,
                                        EvidenceRepository evidence) {
        this.assessments = assessments;
        this.identities = identities;
        this.resources = resources;
        this.executions = executions;
        this.findings = findings;
        this.evidence = evidence;
    }

    @Transactional(readOnly = true)
    public AssessmentEntity getContext(UUID id) {
        return assessments.findWithConfigurationById(id)
                .orElseThrow(() -> new IllegalArgumentException("Assessment not found"));
    }

    @Transactional
    public void begin(UUID id, int total) {
        AssessmentEntity assessment = requireAssessment(id);
        if (assessment.getStatus() == AssessmentStatus.CANCELLED) return;
        assessment.start(total);
    }

    @Transactional
    public void updateProgress(UUID id, String current, int completed) {
        AssessmentEntity assessment = requireAssessment(id);
        if (assessment.getStatus() == AssessmentStatus.RUNNING) {
            assessment.updateProgress(current, completed);
        }
    }

    @Transactional
    public UUID beginExecution(UUID assessmentId,
                               com.traceget.common.TestModule module) {
        AssessmentEntity assessment = requireAssessment(assessmentId);
        TestExecutionEntity execution = new TestExecutionEntity(
                assessment, module, module.name().replace('_', ' '));
        return executions.save(execution).getId();
    }

    @Transactional
    public void finishExecution(UUID executionId, TestExecutionStatus status,
                                String safeError) {
        TestExecutionEntity execution = executions.findById(executionId)
                .orElseThrow(() -> new IllegalArgumentException("Test execution not found"));
        if (status == TestExecutionStatus.COMPLETED) {
            execution.complete();
        } else {
            execution.fail(safeError);
        }
    }

    @Transactional
    public void recordFinding(UUID assessmentId, AssessmentObservation observation) {
        AssessmentEntity assessment = requireAssessment(assessmentId);
        TestResourceEntity resource = resources.findById(observation.resource().getId())
                .orElseThrow(() -> new IllegalArgumentException("Resource not found"));
        TestIdentityEntity identity = identities.findById(observation.identity().getId())
                .orElseThrow(() -> new IllegalArgumentException("Identity not found"));
        java.net.URI configuredUri = java.net.URI.create(
                assessment.getTargetApplication().getBaseUri())
                .resolve(resource.getResourcePath());
        String endpoint = configuredUri.getScheme() + "://" + configuredUri.getAuthority()
                + configuredUri.getRawPath();
        FindingEntity finding = findings.save(new FindingEntity(
                assessment, resource, identity, observation.module(),
                observation.severity(), observation.status(), observation.title(),
                endpoint, observation.expected(), observation.actual(),
                observation.confidence(), observation.explanation(),
                observation.impact(), observation.remediation()));
        evidence.save(new EvidenceEntity(finding, observation.request(),
                observation.response(), observation.responseSha256()));
    }

    @Transactional
    public void complete(UUID id) {
        AssessmentEntity assessment = requireAssessment(id);
        if (assessment.getStatus() == AssessmentStatus.RUNNING) assessment.complete();
    }

    @Transactional
    public void fail(UUID id, String safeError) {
        AssessmentEntity assessment = requireAssessment(id);
        if (assessment.getStatus() == AssessmentStatus.RUNNING
                || assessment.getStatus() == AssessmentStatus.QUEUED) {
            assessment.fail(safeError);
        }
    }

    @Transactional
    public boolean cancel(UUID id) {
        AssessmentEntity assessment = requireAssessment(id);
        if (assessment.getStatus() == AssessmentStatus.QUEUED
                || assessment.getStatus() == AssessmentStatus.RUNNING) {
            assessment.cancel();
            return true;
        }
        return false;
    }

    private AssessmentEntity requireAssessment(UUID id) {
        return assessments.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Assessment not found"));
    }
}
