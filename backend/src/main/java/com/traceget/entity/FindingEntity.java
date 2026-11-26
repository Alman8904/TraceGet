package com.traceget.entity;

import com.traceget.common.FindingSeverity;
import com.traceget.common.FindingStatus;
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
@Table(name = "finding")
public class FindingEntity {
    @Id
    @GeneratedValue
    @UuidGenerator
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "assessment_id", nullable = false)
    private AssessmentEntity assessment;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "resource_id")
    private TestResourceEntity resource;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "identity_id")
    private TestIdentityEntity identity;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 40)
    private TestModule category;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private FindingSeverity severity;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private FindingStatus status;

    @Column(nullable = false, length = 180)
    private String title;

    @Column(name = "affected_endpoint", nullable = false, length = 2048)
    private String affectedEndpoint;

    @Column(name = "expected_behavior", nullable = false, length = 1000)
    private String expectedBehavior;

    @Column(name = "actual_behavior", nullable = false, length = 1000)
    private String actualBehavior;

    @Column(nullable = false)
    private int confidence;

    @Column(nullable = false, length = 4000)
    private String explanation;

    @Column(name = "potential_impact", nullable = false, length = 2000)
    private String potentialImpact;

    @Column(nullable = false, length = 2000)
    private String remediation;

    @Column(name = "discovered_at", nullable = false, updatable = false)
    private Instant discoveredAt;

    protected FindingEntity() {
    }

    public FindingEntity(AssessmentEntity assessment, TestResourceEntity resource,
                         TestIdentityEntity identity, TestModule category,
                         FindingSeverity severity, FindingStatus status,
                         String title, String affectedEndpoint,
                         String expectedBehavior, String actualBehavior,
                         int confidence, String explanation,
                         String potentialImpact, String remediation) {
        this.assessment = assessment;
        this.resource = resource;
        this.identity = identity;
        this.category = category;
        this.severity = severity;
        this.status = status;
        this.title = title;
        this.affectedEndpoint = affectedEndpoint;
        this.expectedBehavior = expectedBehavior;
        this.actualBehavior = actualBehavior;
        this.confidence = confidence;
        this.explanation = explanation;
        this.potentialImpact = potentialImpact;
        this.remediation = remediation;
        this.discoveredAt = Instant.now();
    }

    public UUID getId() { return id; }
    public AssessmentEntity getAssessment() { return assessment; }
    public TestResourceEntity getResource() { return resource; }
    public TestIdentityEntity getIdentity() { return identity; }
    public TestModule getCategory() { return category; }
    public FindingSeverity getSeverity() { return severity; }
    public FindingStatus getStatus() { return status; }
    public String getTitle() { return title; }
    public String getAffectedEndpoint() { return affectedEndpoint; }
    public String getExpectedBehavior() { return expectedBehavior; }
    public String getActualBehavior() { return actualBehavior; }
    public int getConfidence() { return confidence; }
    public String getExplanation() { return explanation; }
    public String getPotentialImpact() { return potentialImpact; }
    public String getRemediation() { return remediation; }
    public Instant getDiscoveredAt() { return discoveredAt; }

    public void setStatus(FindingStatus status) {
        this.status = status;
    }
}
