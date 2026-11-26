package com.traceget.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import org.hibernate.annotations.UuidGenerator;

import java.util.UUID;

@Entity
@Table(name = "test_resource")
public class TestResourceEntity {
    @Id
    @GeneratedValue
    @UuidGenerator
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "target_application_id", nullable = false)
    private TargetApplicationEntity targetApplication;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "owner_identity_id")
    private TestIdentityEntity owner;

    @Column(nullable = false, length = 120)
    private String name;

    @Column(name = "resource_path", nullable = false, length = 2048)
    private String resourcePath;

    @Column(name = "expected_sha256", length = 64)
    private String expectedSha256;

    @Version
    private long version;

    protected TestResourceEntity() {
    }

    public TestResourceEntity(TargetApplicationEntity targetApplication, String name,
                              String resourcePath, TestIdentityEntity owner,
                              String expectedSha256) {
        this.targetApplication = targetApplication;
        this.name = name;
        this.resourcePath = resourcePath;
        this.owner = owner;
        this.expectedSha256 = expectedSha256;
    }

    public UUID getId() {
        return id;
    }

    public TargetApplicationEntity getTargetApplication() {
        return targetApplication;
    }

    public TestIdentityEntity getOwner() {
        return owner;
    }

    public String getName() {
        return name;
    }

    public String getResourcePath() {
        return resourcePath;
    }

    public String getExpectedSha256() {
        return expectedSha256;
    }

    public void setOwner(TestIdentityEntity owner) {
        this.owner = owner;
    }

    public void setExpectedSha256(String expectedSha256) {
        this.expectedSha256 = expectedSha256;
    }

    public void update(String name, String resourcePath, TestIdentityEntity owner,
                       String expectedSha256) {
        this.name = name;
        this.resourcePath = resourcePath;
        this.owner = owner;
        this.expectedSha256 = expectedSha256;
    }
}
