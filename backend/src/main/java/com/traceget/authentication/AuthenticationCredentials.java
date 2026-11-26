package com.traceget.authentication;

import com.traceget.common.AuthenticationMethod;

import java.util.Map;

public record AuthenticationCredentials(
        AuthenticationMethod method,
        String headerName,
        Map<String, String> values
) {
    public AuthenticationCredentials {
        values = Map.copyOf(values);
    }

    @Override
    public String toString() {
        return "AuthenticationCredentials[method=" + method
                + ", headerName=" + headerName + ", values=<redacted>]";
    }
}
