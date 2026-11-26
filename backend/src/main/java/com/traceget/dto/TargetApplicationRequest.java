package com.traceget.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record TargetApplicationRequest(
        @NotBlank @Size(max = 120) String name,
        @NotBlank @Size(max = 2048) String baseUri,
        @jakarta.validation.constraints.Min(100)
        @jakarta.validation.constraints.Max(30000) Integer requestTimeoutMs,
        @jakarta.validation.constraints.Min(1024)
        @jakarta.validation.constraints.Max(10485760) Long maxResponseBytes
) {
}
