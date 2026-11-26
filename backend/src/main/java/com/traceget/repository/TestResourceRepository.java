package com.traceget.repository;

import com.traceget.entity.TestResourceEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TestResourceRepository extends JpaRepository<TestResourceEntity, UUID> {
    List<TestResourceEntity> findAllByTargetApplication_Id(UUID targetId);

    Optional<TestResourceEntity> findByIdAndTargetApplication_Id(
            UUID id, UUID targetId);
}
