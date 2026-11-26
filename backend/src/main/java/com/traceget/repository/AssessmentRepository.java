package com.traceget.repository;

import com.traceget.common.AssessmentStatus;
import com.traceget.entity.AssessmentEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.EntityGraph;

import java.util.List;
import java.util.UUID;
import java.util.Optional;

public interface AssessmentRepository extends JpaRepository<AssessmentEntity, UUID> {
    List<AssessmentEntity> findByStatus(AssessmentStatus status);

    long countByStatus(AssessmentStatus status);

    @EntityGraph(attributePaths = {
            "targetApplication", "testIdentities", "testIdentities.targetApplication",
            "resources", "resources.owner", "resources.owner.targetApplication",
            "resources.targetApplication"
    })
    Optional<AssessmentEntity> findWithConfigurationById(UUID id);

    @Override
    @EntityGraph(attributePaths = "targetApplication")
    List<AssessmentEntity> findAll();

    @EntityGraph(attributePaths = "targetApplication")
    List<AssessmentEntity> findAllByOrderByCreatedAtDesc();

    @EntityGraph(attributePaths = "targetApplication")
    List<AssessmentEntity> findAllByTargetApplication_IdOrderByCreatedAtDesc(UUID targetId);

    java.util.Optional<AssessmentEntity> findByIdAndTargetApplication_Id(
            UUID id, UUID targetId);
}
