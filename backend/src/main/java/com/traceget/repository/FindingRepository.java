package com.traceget.repository;

import com.traceget.common.FindingStatus;
import com.traceget.common.FindingSeverity;
import com.traceget.entity.FindingEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface FindingRepository extends JpaRepository<FindingEntity, UUID> {
    List<FindingEntity> findAllByAssessment_IdOrderByDiscoveredAtDesc(UUID assessmentId);

    long countByStatus(FindingStatus status);

    long countByAssessment_Id(UUID assessmentId);

    long countBySeverity(FindingSeverity severity);
}
