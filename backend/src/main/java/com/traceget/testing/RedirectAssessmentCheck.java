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

@Component
public class RedirectAssessmentCheck implements AssessmentCheck {
    @Override
    public TestModule module() {
        return TestModule.REDIRECTS;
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
            if (response.status() < 300 || response.status() >= 400) continue;
            JsonNode headers = response.responseEvidence().path("headers");
            String location = headers.path("Location").asText();
            boolean crossOrigin = location.contains("[cross-origin redirect redacted]");
            findings.add(new AssessmentObservation(
                    module(), resource, identity, crossOrigin
                            ? FindingSeverity.HIGH : FindingSeverity.LOW,
                    crossOrigin ? FindingStatus.POTENTIAL : FindingStatus.INCONCLUSIVE,
                    crossOrigin ? "Cross-origin redirect observed"
                            : "Redirect observed; destination requires review",
                    "Credentials must not be forwarded to an unrelated origin",
                    crossOrigin ? "Cross-origin Location was detected and redacted; redirect was not followed"
                            : "Redirect was not followed; destination is not available in sanitized evidence",
                    crossOrigin ? 80 : 35,
                    "The HTTP client does not follow redirects, so no credentials were forwarded to the destination.",
                    "A client that follows unsafe redirects could disclose credentials or protected data.",
                    "Validate redirect destinations against an explicit same-origin allowlist and never "
                            + "forward credentials across origins.",
                    response.requestEvidence(), response.responseEvidence(), response.sha256()));
        }
        return findings;
    }
}
