package com.traceget.repository;

import com.traceget.entity.EvidenceEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EvidenceRepository extends JpaRepository<EvidenceEntity, UUID> {
    List<EvidenceEntity> findAllByFinding_IdOrderByCapturedAt(UUID findingId);
}
