package com.traceget.repository;

import com.traceget.entity.TestExecutionEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface TestExecutionRepository extends JpaRepository<TestExecutionEntity, UUID> {
    List<TestExecutionEntity> findAllByAssessment_IdOrderByStartedAt(UUID assessmentId);

    long countByAssessment_Id(UUID assessmentId);
}
