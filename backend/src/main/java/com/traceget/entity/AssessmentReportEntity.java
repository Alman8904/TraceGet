package com.traceget.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.OneToOne;
import jakarta.persistence.Table;
import org.hibernate.annotations.UuidGenerator;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "assessment_report")
public class AssessmentReportEntity {
    @Id
    @GeneratedValue
    @UuidGenerator
    private UUID id;

    @OneToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "assessment_id", nullable = false, unique = true)
    private AssessmentEntity assessment;

    @Column(name = "signature_hmac", nullable = false, length = 64)
    private String signatureHmac;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected AssessmentReportEntity() {
    }

    public AssessmentReportEntity(AssessmentEntity assessment, String signatureHmac) {
        this.assessment = assessment;
        this.signatureHmac = signatureHmac;
        this.createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public AssessmentEntity getAssessment() { return assessment; }
    public String getSignatureHmac() { return signatureHmac; }
    public Instant getCreatedAt() { return createdAt; }

    public void updateSignatureHmac(String signatureHmac) {
        this.signatureHmac = signatureHmac;
    }
}
