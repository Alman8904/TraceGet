package com.traceget.repository;

import com.traceget.entity.TargetApplicationEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.UUID;

public interface TargetApplicationRepository
        extends JpaRepository<TargetApplicationEntity, UUID> {
}
