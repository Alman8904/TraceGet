package com.traceget.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import jakarta.validation.constraints.Pattern;

import java.util.UUID;

public record TestResourceRequest(
        @NotBlank @Size(max = 120) String name,
        @NotBlank @Size(max = 2048) String resourcePath,
        UUID ownerIdentityId,
        @Pattern(regexp = "(?i)[a-f0-9]{64}") String expectedSha256
) {
}
