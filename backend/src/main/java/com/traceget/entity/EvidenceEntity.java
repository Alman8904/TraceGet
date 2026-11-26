package com.traceget.entity;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.annotations.UuidGenerator;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "evidence")
public class EvidenceEntity {
    @Id
    @GeneratedValue
    @UuidGenerator
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "finding_id", nullable = false)
    private FindingEntity finding;

    @Column(name = "sanitized_request", columnDefinition = "jsonb", nullable = false)
    @JdbcTypeCode(SqlTypes.JSON)
    private JsonNode sanitizedRequest;

    @Column(name = "sanitized_response", columnDefinition = "jsonb", nullable = false)
    @JdbcTypeCode(SqlTypes.JSON)
    private JsonNode sanitizedResponse;

    @Column(name = "response_sha256", length = 64)
    private String responseSha256;

    @Column(name = "captured_at", nullable = false, updatable = false)
    private Instant capturedAt;

    protected EvidenceEntity() {
    }

    public EvidenceEntity(FindingEntity finding, JsonNode sanitizedRequest,
                         JsonNode sanitizedResponse, String responseSha256) {
        this.finding = finding;
        this.sanitizedRequest = sanitizedRequest.deepCopy();
        this.sanitizedResponse = sanitizedResponse.deepCopy();
        this.responseSha256 = responseSha256;
        this.capturedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public FindingEntity getFinding() { return finding; }
    public JsonNode getSanitizedRequest() { return sanitizedRequest; }
    public JsonNode getSanitizedResponse() { return sanitizedResponse; }
    public String getResponseSha256() { return responseSha256; }
    public Instant getCapturedAt() { return capturedAt; }
}
