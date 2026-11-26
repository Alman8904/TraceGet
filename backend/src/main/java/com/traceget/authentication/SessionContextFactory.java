package com.traceget.authentication;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.traceget.entity.AuthenticationProfileEntity;
import com.traceget.entity.TestIdentityEntity;
import com.traceget.entity.TargetApplicationEntity;
import com.traceget.repository.AuthenticationProfileRepository;
import org.springframework.stereotype.Component;

import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.io.InputStream;
import java.util.Map;
import java.util.UUID;

@Component
public class SessionContextFactory {
    private final AuthenticationProfileRepository profiles;
    private final CredentialEncryptionService encryption;
    private final ObjectMapper objectMapper;

    public SessionContextFactory(AuthenticationProfileRepository profiles,
                                 CredentialEncryptionService encryption,
                                 ObjectMapper objectMapper) {
        this.profiles = profiles;
        this.encryption = encryption;
        this.objectMapper = objectMapper;
    }

    public SessionContext create(TestIdentityEntity identity) {
        if (identity.getStatus() != com.traceget.common.IdentityStatus.ACTIVE) {
            throw new IllegalStateException("Identity is disabled");
        }
        TargetApplicationEntity target = identity.getTargetApplication();
        URI targetUri = URI.create(target.getBaseUri());
        AuthenticationCredentials credentials = profiles.findById(identity.getId())
                .map(this::decode)
                .orElse(null);
        if (identity.getRole() == com.traceget.common.IdentityRole.ANONYMOUS
                && credentials != null) {
            throw new IllegalStateException(
                    "Anonymous identity has an authentication profile");
        }
        if (identity.getRole() != com.traceget.common.IdentityRole.ANONYMOUS
                && credentials == null) {
            throw new IllegalStateException(
                    "An authentication profile is required for this identity");
        }

        CookieManager cookieManager = new CookieManager(null, CookiePolicy.ACCEPT_ORIGINAL_SERVER);
        HttpClient client = HttpClient.newBuilder()
                .cookieHandler(cookieManager)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        return new SessionContext(
                identity.getId(),
                origin(targetUri),
                client,
                cookieManager,
                credentials
        );
    }

    public SessionContext createInvalidCredentialContext(TestIdentityEntity identity) {
        if (identity.getStatus() != com.traceget.common.IdentityStatus.ACTIVE) {
            throw new IllegalStateException("Identity is disabled");
        }
        TargetApplicationEntity target = identity.getTargetApplication();
        URI targetUri = URI.create(target.getBaseUri());
        AuthenticationCredentials configured = profiles.findById(identity.getId())
                .map(this::decode)
                .orElse(new AuthenticationCredentials(
                        com.traceget.common.AuthenticationMethod.BEARER_TOKEN,
                        null, Map.of("token", "traceget-invalid-demo-token")));
        AuthenticationCredentials invalid = switch (configured.method()) {
            case SESSION_COOKIE -> new AuthenticationCredentials(configured.method(),
                    null, Map.of("cookie", "traceget-invalid-session=invalid"));
            case BEARER_TOKEN -> new AuthenticationCredentials(configured.method(),
                    null, Map.of("token", "traceget-invalid-demo-token"));
            case CUSTOM_HEADER -> new AuthenticationCredentials(configured.method(),
                    configured.headerName(), Map.of("value", "traceget-invalid-demo-token"));
        };
        CookieManager cookies = new CookieManager(null, CookiePolicy.ACCEPT_ORIGINAL_SERVER);
        HttpClient client = HttpClient.newBuilder()
                .cookieHandler(cookies)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        return new SessionContext(identity.getId(), origin(targetUri), client,
                cookies, invalid);
    }

    void applyCredentials(UUID expectedIdentityId, SessionContext session,
                          URI requestUri, HttpRequest.Builder request) {
        if (!session.identityId().equals(expectedIdentityId)) {
            throw new SecurityException(
                    "Session context does not belong to the requested identity");
        }
        requireSameOrigin(session, requestUri);
        AuthenticationCredentials credentials = session.credentials();
        if (credentials == null) return;

        switch (credentials.method()) {
            case SESSION_COOKIE -> request.header("Cookie", requiredValue(
                    credentials.values(), "cookie"));
            case BEARER_TOKEN -> request.header("Authorization", "Bearer "
                    + requiredValue(credentials.values(), "token"));
            case CUSTOM_HEADER -> request.header(credentials.headerName(),
                    requiredValue(credentials.values(), "value"));
        }
    }

    public HttpResponse<Void> sendGet(
            UUID expectedIdentityId, SessionContext session, URI requestUri)
            throws java.io.IOException, InterruptedException {
        HttpRequest.Builder request = HttpRequest.newBuilder(requestUri)
                .timeout(java.time.Duration.ofSeconds(10))
                .GET();
        applyCredentials(expectedIdentityId, session, requestUri, request);
        return session.client().send(
                request.build(), HttpResponse.BodyHandlers.discarding());
    }

    public HttpResponse<InputStream> send(
            UUID expectedIdentityId, SessionContext session, URI requestUri,
            String method, String range, int timeoutMs)
            throws java.io.IOException, InterruptedException {
        if (!java.util.Set.of("GET", "HEAD").contains(method)) {
            throw new IllegalArgumentException("Only GET and HEAD are supported");
        }
        HttpRequest.Builder request = HttpRequest.newBuilder(requestUri)
                .timeout(java.time.Duration.ofMillis(timeoutMs))
                .method(method, HttpRequest.BodyPublishers.noBody());
        if (range != null) request.header("Range", range);
        applyCredentials(expectedIdentityId, session, requestUri, request);
        return session.client().send(
                request.build(), HttpResponse.BodyHandlers.ofInputStream());
    }

    public static void requireSameOrigin(SessionContext session, URI requestUri) {
        if (!session.targetOrigin().equals(origin(requestUri))) {
            throw new SecurityException(
                    "Identity credentials may only be sent to the registered target origin");
        }
    }

    private AuthenticationCredentials decode(AuthenticationProfileEntity profile) {
        try {
            byte[] plaintext = encryption.decrypt(profile.getEncryptedCredentials());
            try {
                Map<String, String> values = objectMapper.readValue(
                        plaintext, new TypeReference<Map<String, String>>() {});
                return new AuthenticationCredentials(
                        profile.getMethod(), profile.getHeaderName(), values);
            } finally {
                java.util.Arrays.fill(plaintext, (byte) 0);
            }
        } catch (java.io.IOException exception) {
            throw new IllegalStateException(
                    "Stored authentication profile could not be decoded");
        }
    }

    private static String requiredValue(Map<String, String> values, String name) {
        String value = values.get(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("Authentication profile is missing " + name);
        }
        return value;
    }

    private static String origin(URI uri) {
        String scheme = uri.getScheme();
        String host = uri.getHost();
        if (scheme == null || host == null
                || (!scheme.equalsIgnoreCase("http")
                    && !scheme.equalsIgnoreCase("https"))
                || uri.getUserInfo() != null) {
            throw new IllegalArgumentException("Target must be an HTTP(S) origin without user info");
        }
        int port = uri.getPort();
        if (port < 0) port = scheme.equalsIgnoreCase("https") ? 443 : 80;
        return scheme.toLowerCase(java.util.Locale.ROOT) + "://"
                + host.toLowerCase(java.util.Locale.ROOT) + ":" + port;
    }

}
