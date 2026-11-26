package com.traceget.dto;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.List;
import java.util.UUID;

public record AssessmentIdentityRequest(
        @NotNull @Size(max = 100) List<@NotNull UUID> identityIds
) {
}
