package com.traceget.authentication;

import java.net.CookieManager;
import java.net.http.HttpClient;
import java.util.UUID;

public final class SessionContext {
    private final UUID identityId;
    private final String targetOrigin;
    private final HttpClient client;
    private final CookieManager cookieManager;
    private final AuthenticationCredentials credentials;

    SessionContext(UUID identityId, String targetOrigin, HttpClient client,
                   CookieManager cookieManager,
                   AuthenticationCredentials credentials) {
        this.identityId = identityId;
        this.targetOrigin = targetOrigin;
        this.client = client;
        this.cookieManager = cookieManager;
        this.credentials = credentials;
    }

    public UUID identityId() {
        return identityId;
    }

    String targetOrigin() {
        return targetOrigin;
    }

    HttpClient client() {
        return client;
    }

    CookieManager cookieManager() {
        return cookieManager;
    }

    AuthenticationCredentials credentials() {
        return credentials;
    }

    @Override
    public String toString() {
        return "SessionContext[identityId=" + identityId
                + ", targetOrigin=" + targetOrigin + ", credentials=<redacted>]";
    }
}
