package com.traceget.entity;

import com.traceget.common.IdentityRole;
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

import java.util.UUID;

@Entity
@Table(name = "access_policy", uniqueConstraints =
        @UniqueConstraint(name = "access_policy_resource_role_uq",
                columnNames = {"resource_id", "role"}))
public class AccessPolicyEntity {
    @Id
    @GeneratedValue
    @UuidGenerator
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "resource_id", nullable = false)
    private TestResourceEntity resource;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private IdentityRole role;

    @Column(name = "can_read", nullable = false)
    private boolean canRead;

    @Version
    private long version;

    protected AccessPolicyEntity() {
    }

    public AccessPolicyEntity(TestResourceEntity resource,
                              IdentityRole role, boolean canRead) {
        this.resource = resource;
        this.role = role;
        this.canRead = canRead;
    }

    public UUID getId() {
        return id;
    }

    public TestResourceEntity getResource() {
        return resource;
    }

    public IdentityRole getRole() {
        return role;
    }

    public boolean isCanRead() {
        return canRead;
    }

    public void update(boolean canRead) {
        this.canRead = canRead;
    }
}
