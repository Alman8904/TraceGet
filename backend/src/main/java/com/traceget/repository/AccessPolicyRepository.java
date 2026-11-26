package com.traceget.repository;

import com.traceget.entity.AccessPolicyEntity;
import com.traceget.common.IdentityRole;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AccessPolicyRepository extends JpaRepository<AccessPolicyEntity, UUID> {
    List<AccessPolicyEntity> findAllByResource_Id(UUID resourceId);

    Optional<AccessPolicyEntity> findByResource_IdAndRole(
            UUID resourceId, IdentityRole role);
}
