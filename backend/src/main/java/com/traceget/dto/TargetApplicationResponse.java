package com.traceget.dto;

import java.util.UUID;

public record TargetApplicationResponse(
        UUID id, String name, String baseUri,
        int requestTimeoutMs, long maxResponseBytes) {
}
