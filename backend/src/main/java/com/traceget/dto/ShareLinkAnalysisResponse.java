package com.traceget.dto;

import java.time.Instant;
import java.util.List;

public record ShareLinkAnalysisResponse(
        String provider,
        boolean recognized,
        Instant expiresAt,
        boolean expired,
        String scope,
        String permissions,
        String protocol,
        boolean overlyPermissive,
        List<String> observations
) {
}
