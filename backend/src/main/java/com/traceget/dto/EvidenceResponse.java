package com.traceget.dto;

import com.fasterxml.jackson.databind.JsonNode;

import java.time.Instant;
import java.util.UUID;

public record EvidenceResponse(
        UUID id,
        UUID findingId,
        JsonNode request,
        JsonNode response,
        String responseSha256,
        Instant capturedAt
) {
}
