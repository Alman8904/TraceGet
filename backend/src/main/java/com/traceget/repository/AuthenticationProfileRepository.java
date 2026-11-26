package com.traceget.repository;

import com.traceget.entity.AuthenticationProfileEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.UUID;

public interface AuthenticationProfileRepository
        extends JpaRepository<AuthenticationProfileEntity, UUID> {
}
