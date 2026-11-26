package com.traceget.dto;

import com.traceget.common.IdentityRole;
import com.traceget.common.IdentityStatus;
import jakarta.validation.constraints.NotNull;

public record IdentityRoleAssignmentRequest(
        @NotNull IdentityRole role,
        @NotNull IdentityStatus status
) {
}
