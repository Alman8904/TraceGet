package com.traceget.entity;

import com.traceget.common.TestExecutionStatus;
import com.traceget.common.TestModule;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import org.hibernate.annotations.UuidGenerator;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "test_execution")
public class TestExecutionEntity {
    @Id
    @GeneratedValue
    @UuidGenerator
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "assessment_id", nullable = false)
    private AssessmentEntity assessment;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 40)
    private TestModule module;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private TestExecutionStatus status;

    @Column(name = "test_name", nullable = false, length = 160)
    private String testName;

    @Column(name = "started_at", nullable = false)
    private Instant startedAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    @Column(name = "error_summary", length = 1000)
    private String errorSummary;

    protected TestExecutionEntity() {
    }

    public TestExecutionEntity(AssessmentEntity assessment,
                               TestModule module, String testName) {
        this.assessment = assessment;
        this.module = module;
        this.testName = testName;
        this.status = TestExecutionStatus.RUNNING;
        this.startedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public AssessmentEntity getAssessment() { return assessment; }
    public TestModule getModule() { return module; }
    public TestExecutionStatus getStatus() { return status; }
    public String getTestName() { return testName; }
    public Instant getStartedAt() { return startedAt; }
    public Instant getCompletedAt() { return completedAt; }
    public String getErrorSummary() { return errorSummary; }

    public void complete() {
        status = TestExecutionStatus.COMPLETED;
        completedAt = Instant.now();
    }

    public void fail(String safeError) {
        status = TestExecutionStatus.FAILED;
        errorSummary = safeError;
        completedAt = Instant.now();
    }
}
