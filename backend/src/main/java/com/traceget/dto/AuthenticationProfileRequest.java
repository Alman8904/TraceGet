package com.traceget.dto;

import com.traceget.common.AuthenticationMethod;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.Map;

public record AuthenticationProfileRequest(
        @NotNull AuthenticationMethod method,
        @Size(max = 128) String headerName,
        @NotEmpty Map<@Size(max = 128) String, @Size(max = 8192) String> credentials
) {
    @Override
    public String toString() {
        return "AuthenticationProfileRequest[method=" + method
                + ", headerName=" + headerName
                + ", credentialFields="
                + (credentials == null ? "<unavailable>" : credentials.keySet()) + "]";
    }
}
