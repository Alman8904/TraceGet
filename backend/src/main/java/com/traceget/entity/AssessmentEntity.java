package com.traceget.entity;

import com.traceget.common.AssessmentStatus;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.JoinTable;
import jakarta.persistence.ManyToMany;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.FetchType;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import org.hibernate.annotations.UuidGenerator;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;

@Entity
@Table(name = "assessment")
public class AssessmentEntity {
    @Id
    @GeneratedValue
    @UuidGenerator
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "target_application_id")
    private TargetApplicationEntity targetApplication;

    @ManyToMany
    @JoinTable(name = "assessment_identity",
            joinColumns = @JoinColumn(name = "assessment_id"),
            inverseJoinColumns = @JoinColumn(name = "identity_id"))
    private Set<TestIdentityEntity> testIdentities = new HashSet<>();

    @ManyToMany
    @JoinTable(name = "assessment_resource",
            joinColumns = @JoinColumn(name = "assessment_id"),
            inverseJoinColumns = @JoinColumn(name = "resource_id"))
    private Set<TestResourceEntity> resources = new HashSet<>();

    @Column(name = "selected_modules", columnDefinition = "jsonb", nullable = false)
    @JdbcTypeCode(SqlTypes.JSON)
    private JsonNode selectedModules = JsonNodeFactory.instance.arrayNode();

    @Column(name = "started_at")
    private Instant startedAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    @Column(name = "current_test", length = 160)
    private String currentTest;

    @Column(name = "progress_completed", nullable = false)
    private int progressCompleted;

    @Column(name = "progress_total", nullable = false)
    private int progressTotal;

    @Column(name = "error_summary", length = 1000)
    private String errorSummary;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private AssessmentStatus status;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Version
    private long version;

    protected AssessmentEntity() {
    }

    public AssessmentEntity(AssessmentStatus status) {
        this.status = status;
        this.createdAt = Instant.now();
    }

    public UUID getId() {
        return id;
    }

    public AssessmentStatus getStatus() {
        return status;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public long getVersion() {
        return version;
    }

    public TargetApplicationEntity getTargetApplication() {
        return targetApplication;
    }

    public Set<TestIdentityEntity> getTestIdentities() {
        return Set.copyOf(testIdentities);
    }

    public Set<TestResourceEntity> getResources() {
        return Set.copyOf(resources);
    }

    public JsonNode getSelectedModules() {
        return selectedModules;
    }

    public Instant getStartedAt() {
        return startedAt;
    }

    public Instant getCompletedAt() {
        return completedAt;
    }

    public String getCurrentTest() {
        return currentTest;
    }

    public int getProgressCompleted() {
        return progressCompleted;
    }

    public int getProgressTotal() {
        return progressTotal;
    }

    public String getErrorSummary() {
        return errorSummary;
    }

    public void assignIdentities(TargetApplicationEntity target,
                                 Set<TestIdentityEntity> identities) {
        this.targetApplication = target;
        this.testIdentities.clear();
        this.testIdentities.addAll(identities);
    }

    public void configure(TargetApplicationEntity target,
                          Set<TestIdentityEntity> identities,
                          Set<TestResourceEntity> resources,
                          JsonNode modules) {
        this.targetApplication = target;
        this.testIdentities.clear();
        this.testIdentities.addAll(identities);
        this.resources.clear();
        this.resources.addAll(resources);
        this.selectedModules = modules.deepCopy();
        this.status = AssessmentStatus.QUEUED;
    }

    public void start(int total) {
        this.status = AssessmentStatus.RUNNING;
        this.startedAt = Instant.now();
        this.completedAt = null;
        this.currentTest = null;
        this.progressCompleted = 0;
        this.progressTotal = total;
        this.errorSummary = null;
    }

    public void updateProgress(String currentTest, int completed) {
        this.currentTest = currentTest;
        this.progressCompleted = completed;
    }

    public void complete() {
        this.status = AssessmentStatus.COMPLETED;
        this.progressCompleted = this.progressTotal;
        this.currentTest = null;
        this.completedAt = Instant.now();
    }

    public void fail(String errorSummary) {
        this.status = AssessmentStatus.FAILED;
        this.errorSummary = errorSummary;
        this.currentTest = null;
        this.completedAt = Instant.now();
    }

    public void cancel() {
        this.status = AssessmentStatus.CANCELLED;
        this.currentTest = null;
        this.completedAt = Instant.now();
    }
}
