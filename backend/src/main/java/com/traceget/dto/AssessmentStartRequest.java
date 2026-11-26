package com.traceget.dto;

import com.traceget.common.TestModule;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.List;
import java.util.UUID;

public record AssessmentStartRequest(
        @NotNull UUID targetId,
        @NotEmpty @Size(max = 10) List<@NotNull UUID> identityIds,
        @NotEmpty @Size(max = 10) List<@NotNull UUID> resourceIds,
        @NotEmpty @Size(max = 8) List<@NotNull TestModule> modules
) {
}
