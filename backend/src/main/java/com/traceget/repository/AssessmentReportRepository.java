package com.traceget.repository;

import com.traceget.entity.AssessmentReportEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface AssessmentReportRepository
        extends JpaRepository<AssessmentReportEntity, UUID> {
    Optional<AssessmentReportEntity> findByAssessment_Id(UUID assessmentId);
}
