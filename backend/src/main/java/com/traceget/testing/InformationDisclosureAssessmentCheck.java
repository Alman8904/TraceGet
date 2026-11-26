package com.traceget.testing;

import com.fasterxml.jackson.databind.JsonNode;
import com.traceget.authentication.SessionContext;
import com.traceget.common.FindingSeverity;
import com.traceget.common.FindingStatus;
import com.traceget.common.TestModule;
import com.traceget.entity.AssessmentEntity;
import com.traceget.entity.TestIdentityEntity;
import com.traceget.entity.TestResourceEntity;
import com.traceget.verification.ProbeResponse;
import com.traceget.verification.ProbeService;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

@Component
public class InformationDisclosureAssessmentCheck implements AssessmentCheck {
    private static final Pattern INTERNAL_PATH = Pattern.compile(
            "(?i)(/home/[^\\s\"']+|/var/www/[^\\s\"']+|/var/lib/[^\\s\"']+|"
                    + "/srv/[^\\s\"']+|/etc/[^\\s\"']+|/opt/[^\\s\"']+|"
                    + "[A-Z]:\\\\Users\\\\[^\\s\"']+)");
    private static final Pattern SECRET_MARKER = Pattern.compile(
            "(?i)(password\\s*[:=]|api[_-]?key\\s*[:=]|private[_-]?key|access[_-]?token\\s*[:=])");

    @Override
    public TestModule module() {
        return TestModule.INFORMATION_DISCLOSURE;
    }

    @Override
    public List<AssessmentObservation> execute(
            AssessmentEntity assessment, ProbeService probes,
            Map<UUID, SessionContext> sessions) throws Exception {
        List<AssessmentObservation> findings = new ArrayList<>();
        for (TestResourceEntity resource : assessment.getResources()) {
            TestIdentityEntity identity = resource.getOwner();
            if (identity == null) continue;
            ProbeResponse response = probes.request(
                    assessment.getTargetApplication(), identity, resource,
                    "GET", null, sessions);
            JsonNode headers = response.responseEvidence().path("headers");
            boolean serverHeader = headers.has("Server") || headers.has("X-Powered-By");
            JsonNode redactedHeaders = response.responseEvidence().path("redactedHeaders");
            boolean sensitiveHeaderPresent = redactedHeaders.isArray()
                    && java.util.stream.StreamSupport.stream(
                            redactedHeaders.spliterator(), false)
                    .anyMatch(value -> value.asText().equalsIgnoreCase("Set-Cookie")
                            || value.asText().toLowerCase().contains("token")
                            || value.asText().toLowerCase().contains("secret"));
            boolean bodyMarker = INTERNAL_PATH.matcher(response.boundedText()).find()
                    || SECRET_MARKER.matcher(response.boundedText()).find();
            if (!serverHeader && !bodyMarker && !sensitiveHeaderPresent) continue;
            findings.add(new AssessmentObservation(
                    module(), resource, identity, bodyMarker || sensitiveHeaderPresent
                            ? FindingSeverity.MEDIUM : FindingSeverity.LOW,
                    FindingStatus.POTENTIAL,
                    "Potential sensitive metadata or internal path exposure",
                    "Download responses should not expose secrets, internal paths, or unnecessary software details",
                    bodyMarker ? "A bounded response scan matched an internal-path or secret-like marker"
                            : sensitiveHeaderPresent
                            ? "Response contained a sensitive header name; its value was redacted"
                            : "Response includes Server or X-Powered-By metadata",
                    bodyMarker || sensitiveHeaderPresent ? 70 : 45,
                    "The response body is scanned in memory only; the captured evidence stores headers and hashes, not body text.",
                    "Internal paths, implementation details, or accidental secret material can aid further attacks.",
                    "Remove sensitive diagnostics and unnecessary server-identification headers from file responses.",
                    response.requestEvidence(), response.responseEvidence(), response.sha256()));
        }
        return findings;
    }
}
