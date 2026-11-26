package com.traceget.service;

import com.traceget.dto.ShareLinkAnalysisResponse;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Service
public class AzureSasAnalyzer {
    public ShareLinkAnalysisResponse analyze(String value) {
        URI uri;
        try {
            uri = URI.create(value);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException("Share link is not a valid URL");
        }
        Map<String, String> parameters = parseQuery(uri.getRawQuery());
        boolean recognized = parameters.containsKey("sig")
                && parameters.containsKey("sv")
                && (parameters.containsKey("sp") || parameters.containsKey("sr"));
        if (!recognized) {
            return new ShareLinkAnalysisResponse("unknown", false, null, false,
                    null, null, null, false,
                    List.of("Only Azure SAS parameter patterns are recognized; "
                            + "no link was requested or validated."));
        }
        List<String> observations = new ArrayList<>();
        Instant expiry = null;
        try {
            if (parameters.containsKey("se")) {
                expiry = Instant.parse(parameters.get("se"));
            } else {
                observations.add("SAS link has no expiry parameter.");
            }
        } catch (DateTimeParseException exception) {
            observations.add("SAS expiry is present but could not be parsed.");
        }
        boolean expired = expiry != null && !expiry.isAfter(Instant.now());
        if (expired) observations.add("SAS expiry time has passed; revocation was not tested.");
        String permissions = parameters.getOrDefault("sp", "");
        boolean excessive = permissions.matches(".*[cwdelait].*");
        if (excessive) {
            observations.add("SAS permissions include write/create/delete or management-like access.");
        }
        String protocol = parameters.getOrDefault("spr", "http,https");
        if (!protocol.toLowerCase(Locale.ROOT).equals("https")) {
            observations.add("SAS does not restrict transport to HTTPS only.");
        }
        String scope = parameters.getOrDefault("sr",
                parameters.getOrDefault("s", "not specified"));
        if (observations.isEmpty()) observations.add("No obvious SAS configuration issue detected.");
        return new ShareLinkAnalysisResponse("azure-sas", true, expiry, expired,
                scope, permissions, protocol, excessive, List.copyOf(observations));
    }

    private static Map<String, String> parseQuery(String query) {
        Map<String, String> values = new LinkedHashMap<>();
        if (query == null) return values;
        for (String part : query.split("&")) {
            int separator = part.indexOf('=');
            if (separator <= 0) continue;
            String key = URLDecoder.decode(part.substring(0, separator),
                    StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
            String value = URLDecoder.decode(part.substring(separator + 1),
                    StandardCharsets.UTF_8);
            if (!key.equals("sig")) values.put(key, value);
            else values.put(key, "[redacted]");
        }
        return values;
    }
}
