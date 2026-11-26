package com.traceget.verification;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.traceget.authentication.SessionContext;
import com.traceget.authentication.SessionContextFactory;
import com.traceget.entity.TargetApplicationEntity;
import com.traceget.entity.TestIdentityEntity;
import com.traceget.entity.TestResourceEntity;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

@Component
public class ProbeService {
    private static final int TEXT_CAPTURE_LIMIT = 8192;
    private static final java.util.Set<String> REDACTED_HEADERS = java.util.Set.of(
            "authorization", "cookie", "set-cookie", "proxy-authorization",
            "x-api-key", "www-authenticate");

    private final SessionContextFactory contexts;
    private final ObjectMapper objectMapper;

    public ProbeService(SessionContextFactory contexts, ObjectMapper objectMapper) {
        this.contexts = contexts;
        this.objectMapper = objectMapper;
    }

    public ProbeResponse request(TargetApplicationEntity target,
                                 TestIdentityEntity identity,
                                 TestResourceEntity resource,
                                 String method,
                                 String range,
                                 Map<UUID, SessionContext> sessions) throws Exception {
        return request(target, identity, resource, method, range, sessions, null);
    }

    public ProbeResponse requestWithInvalidAuthentication(
            TargetApplicationEntity target,
            TestIdentityEntity identity,
            TestResourceEntity resource,
            String method,
            Map<UUID, SessionContext> sessions) throws Exception {
        return request(target, identity, resource, method, null, sessions,
                contexts.createInvalidCredentialContext(identity));
    }

    private ProbeResponse request(TargetApplicationEntity target,
                                  TestIdentityEntity identity,
                                  TestResourceEntity resource,
                                  String method,
                                  String range,
                                  Map<UUID, SessionContext> sessions,
                                  SessionContext alternateSession) throws Exception {
        URI targetBase = URI.create(target.getBaseUri());
        URI uri = targetBase.resolve(resource.getResourcePath());
        if (!sameOrigin(targetBase, uri)) {
            throw new SecurityException("Configured resource escaped the target origin");
        }
        SessionContext session = alternateSession == null
                ? sessions.computeIfAbsent(identity.getId(), ignored -> {
            try {
                return contexts.create(identity);
            } catch (RuntimeException exception) {
                throw exception;
            }
        }) : alternateSession;

        HttpResponse<InputStream> response = contexts.send(
                identity.getId(), session, uri, method, range,
                target.getRequestTimeoutMs());
        try (InputStream input = response.body()) {
            byte[] bytes = readBounded(input, target.getMaxResponseBytes());
            boolean truncated = bytes.length > target.getMaxResponseBytes();
            int storedLength = truncated ? (int) Math.min(bytes.length,
                    target.getMaxResponseBytes()) : bytes.length;
            byte[] body = java.util.Arrays.copyOf(bytes, storedLength);
            String digest = HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(body));
            String contentType = response.headers()
                    .firstValue("Content-Type").orElse("");
            Map<String, String> safeHeaders = new LinkedHashMap<>();
            java.util.List<String> redactedHeaders = new java.util.ArrayList<>();
            response.headers().map().forEach((name, values) -> {
                if (isSensitiveHeader(name)) {
                    redactedHeaders.add(canonicalHeaderName(name));
                } else {
                    String value = String.join(", ", values);
                    if (name.equalsIgnoreCase("Location")) {
                        value = sanitizeLocation(targetBase, value);
                    }
                    safeHeaders.put(canonicalHeaderName(name), value);
                }
            });
            Map<String, Object> requestEvidence = new LinkedHashMap<>();
            requestEvidence.put("method", method);
            requestEvidence.put("path", uri.getRawPath());
            requestEvidence.put("range", range);
            requestEvidence.put("identityId", identity.getId());
            Map<String, Object> responseEvidence = new LinkedHashMap<>();
            responseEvidence.put("status", response.statusCode());
            responseEvidence.put("headers", safeHeaders);
            responseEvidence.put("redactedHeaders", redactedHeaders);
            responseEvidence.put("contentType", contentType);
            responseEvidence.put("responseLength", body.length);
            responseEvidence.put("truncated", truncated);
            return new ProbeResponse(
                    response.statusCode(), body.length, digest, contentType, truncated,
                    objectMapper.valueToTree(requestEvidence),
                    objectMapper.valueToTree(responseEvidence),
                    new String(body, 0, Math.min(body.length, TEXT_CAPTURE_LIMIT),
                            StandardCharsets.UTF_8));
        }
    }

    private static byte[] readBounded(InputStream input, long limit) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        long remaining = limit + 1;
        while (remaining > 0) {
            int count = input.read(buffer, 0, (int) Math.min(buffer.length, remaining));
            if (count < 0) break;
            output.write(buffer, 0, count);
            remaining -= count;
        }
        return output.toByteArray();
    }

    private static boolean sameOrigin(URI left, URI right) {
        return origin(left).equals(origin(right));
    }

    private static String origin(URI uri) {
        int port = uri.getPort();
        if (port < 0) port = "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
        return uri.getScheme().toLowerCase(Locale.ROOT) + "://"
                + uri.getHost().toLowerCase(Locale.ROOT) + ":" + port;
    }

    private static String sanitizeLocation(URI targetBase, String value) {
        try {
            URI resolved = targetBase.resolve(value);
            return sameOrigin(targetBase, resolved)
                    ? resolved.getRawPath() : "[cross-origin redirect redacted]";
        } catch (IllegalArgumentException exception) {
            return "[invalid redirect location]";
        }
    }

    private static String canonicalHeaderName(String name) {
        StringBuilder result = new StringBuilder(name.length());
        boolean capitalize = true;
        for (char character : name.toCharArray()) {
            if (character == '-') {
                result.append(character);
                capitalize = true;
            } else {
                result.append(capitalize ? Character.toUpperCase(character)
                        : Character.toLowerCase(character));
                capitalize = false;
            }
        }
        return result.toString();
    }

    private static boolean isSensitiveHeader(String name) {
        String normalized = name.toLowerCase(Locale.ROOT);
        return REDACTED_HEADERS.contains(normalized)
                || normalized.contains("token")
                || normalized.contains("secret")
                || normalized.contains("password")
                || normalized.contains("api-key")
                || normalized.contains("api_key")
                || normalized.equals("content-location")
                || normalized.equals("link");
    }
}
