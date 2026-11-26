package com.traceget.dto;

import com.traceget.common.IdentityRole;
import jakarta.validation.constraints.NotNull;

public record AccessPolicyRequest(
        @NotNull IdentityRole role,
        boolean canRead
) {
}
