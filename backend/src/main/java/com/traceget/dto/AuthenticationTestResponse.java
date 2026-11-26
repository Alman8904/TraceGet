package com.traceget.dto;

import java.util.UUID;

public record AuthenticationTestResponse(
        UUID identityId,
        boolean valid,
        int statusCode,
        String message
) {
}
