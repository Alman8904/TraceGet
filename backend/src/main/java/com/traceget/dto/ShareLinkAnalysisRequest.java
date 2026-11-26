package com.traceget.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ShareLinkAnalysisRequest(
        @NotBlank @Size(max = 4096) String url
) {
}
