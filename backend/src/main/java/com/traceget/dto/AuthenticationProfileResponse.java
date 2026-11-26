package com.traceget.dto;

import com.traceget.common.AuthenticationMethod;

import java.util.UUID;

public record AuthenticationProfileResponse(
        UUID identityId,
        AuthenticationMethod method,
        String headerName,
        boolean credentialConfigured
) {
}
