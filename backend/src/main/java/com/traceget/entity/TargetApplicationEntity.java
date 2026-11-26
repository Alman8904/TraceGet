package com.traceget.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import org.hibernate.annotations.UuidGenerator;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "target_application")
public class TargetApplicationEntity {
    @Id
    @GeneratedValue
    @UuidGenerator
    private UUID id;

    @Column(nullable = false, length = 120)
    private String name;

    @Column(name = "base_uri", nullable = false, length = 2048)
    private String baseUri;

    @Column(name = "request_timeout_ms", nullable = false)
    private int requestTimeoutMs;

    @Column(name = "max_response_bytes", nullable = false)
    private long maxResponseBytes;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Version
    private long version;

    protected TargetApplicationEntity() {
    }

    public TargetApplicationEntity(String name, String baseUri) {
        this.name = name;
        this.baseUri = baseUri;
        this.requestTimeoutMs = 5000;
        this.maxResponseBytes = 2_097_152;
        this.createdAt = Instant.now();
    }

    public UUID getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public String getBaseUri() {
        return baseUri;
    }

    public int getRequestTimeoutMs() {
        return requestTimeoutMs;
    }

    public long getMaxResponseBytes() {
        return maxResponseBytes;
    }

    public void update(String name, String baseUri, int requestTimeoutMs,
                       long maxResponseBytes) {
        this.name = name;
        this.baseUri = baseUri;
        this.requestTimeoutMs = requestTimeoutMs;
        this.maxResponseBytes = maxResponseBytes;
    }
}
