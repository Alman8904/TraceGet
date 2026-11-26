package com.traceget.entity;

import com.traceget.common.AuthenticationMethod;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;

import java.util.UUID;

@Entity
@Table(name = "authentication_profile")
public class AuthenticationProfileEntity {
    @Id
    @Column(name = "identity_id")
    private UUID identityId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private AuthenticationMethod method;

    @Column(name = "header_name", length = 128)
    private String headerName;

    @Column(name = "encrypted_credentials", nullable = false)
    private byte[] encryptedCredentials;

    @Version
    private long version;

    protected AuthenticationProfileEntity() {
    }

    public AuthenticationProfileEntity(UUID identityId, AuthenticationMethod method,
                                       String headerName, byte[] encryptedCredentials) {
        this.identityId = identityId;
        this.method = method;
        this.headerName = headerName;
        this.encryptedCredentials = encryptedCredentials.clone();
    }

    public UUID getIdentityId() {
        return identityId;
    }

    public AuthenticationMethod getMethod() {
        return method;
    }

    public String getHeaderName() {
        return headerName;
    }

    public byte[] getEncryptedCredentials() {
        return encryptedCredentials.clone();
    }

    public void update(AuthenticationMethod method, String headerName,
                       byte[] encryptedCredentials) {
        this.method = method;
        this.headerName = headerName;
        this.encryptedCredentials = encryptedCredentials.clone();
    }
}
