package com.traceget.verification;

import com.fasterxml.jackson.databind.JsonNode;

public record ProbeResponse(
        int status,
        long responseLength,
        String sha256,
        String contentType,
        boolean truncated,
        JsonNode requestEvidence,
        JsonNode responseEvidence,
        String boundedText
) {
}
