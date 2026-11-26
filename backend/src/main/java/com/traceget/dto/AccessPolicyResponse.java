package com.traceget.dto;

import com.traceget.common.IdentityRole;

import java.util.UUID;

public record AccessPolicyResponse(
        UUID id,
        UUID resourceId,
        IdentityRole role,
        boolean canRead
) {
}
