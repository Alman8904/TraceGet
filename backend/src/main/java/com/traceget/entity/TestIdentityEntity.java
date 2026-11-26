package com.traceget.entity;

import com.traceget.common.IdentityRole;
import com.traceget.common.IdentityStatus;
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
import jakarta.persistence.UniqueConstraint;
import jakarta.persistence.Version;
import org.hibernate.annotations.UuidGenerator;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "test_identity", uniqueConstraints =
        @UniqueConstraint(name = "test_identity_target_name_uq",
                columnNames = {"target_application_id", "name"}))
public class TestIdentityEntity {
    @Id
    @GeneratedValue
    @UuidGenerator
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "target_application_id", nullable = false)
    private TargetApplicationEntity targetApplication;

    @Column(nullable = false, length = 120)
    private String name;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private IdentityRole role;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private IdentityStatus status;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Version
    private long version;

    protected TestIdentityEntity() {
    }

    public TestIdentityEntity(TargetApplicationEntity targetApplication,
                              String name, IdentityRole role) {
        this.targetApplication = targetApplication;
        this.name = name;
        this.role = role;
        this.status = IdentityStatus.ACTIVE;
        this.createdAt = Instant.now();
    }

    public UUID getId() {
        return id;
    }

    public TargetApplicationEntity getTargetApplication() {
        return targetApplication;
    }

    public String getName() {
        return name;
    }

    public IdentityRole getRole() {
        return role;
    }

    public IdentityStatus getStatus() {
        return status;
    }

    public void update(String name, IdentityRole role, IdentityStatus status) {
        this.name = name;
        this.role = role;
        this.status = status;
    }
}
