package com.traceget.repository;

import com.traceget.entity.TestIdentityEntity;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TestIdentityRepository extends JpaRepository<TestIdentityEntity, UUID> {
    List<TestIdentityEntity> findAllByTargetApplication_Id(UUID targetId);

    @EntityGraph(attributePaths = "targetApplication")
    Optional<TestIdentityEntity> findByIdAndTargetApplication_Id(UUID id, UUID targetId);
}
