package com.traceget.dto;

import com.traceget.common.IdentityRole;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record TestIdentityCreateRequest(
        @NotBlank @Size(max = 120) String name,
        @NotNull IdentityRole role
) {
}
