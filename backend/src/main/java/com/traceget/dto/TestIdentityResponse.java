package com.traceget.dto;

import com.traceget.common.IdentityRole;
import com.traceget.common.IdentityStatus;

import java.util.UUID;

public record TestIdentityResponse(
        UUID id,
        UUID targetApplicationId,
        String name,
        IdentityRole role,
        IdentityStatus status,
        boolean authenticationConfigured
) {
}
