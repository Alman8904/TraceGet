package com.traceget.testing;

import com.fasterxml.jackson.databind.JsonNode;
import com.traceget.authentication.SessionContext;
import com.traceget.common.FindingSeverity;
import com.traceget.common.FindingStatus;
import com.traceget.common.IdentityRole;
import com.traceget.common.TestModule;
import com.traceget.entity.AccessPolicyEntity;
import com.traceget.entity.AssessmentEntity;
import com.traceget.entity.TestIdentityEntity;
import com.traceget.entity.TestResourceEntity;
import com.traceget.repository.AccessPolicyRepository;
import com.traceget.verification.ProbeResponse;
import com.traceget.verification.ProbeService;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
public class HttpDeliveryAssessmentCheck implements AssessmentCheck {
    private final AccessPolicyRepository policies;

    public HttpDeliveryAssessmentCheck(AccessPolicyRepository policies) {
        this.policies = policies;
    }

    @Override
    public TestModule module() {
        return TestModule.HTTP_DELIVERY;
    }

    @Override
    public List<AssessmentObservation> execute(
            AssessmentEntity assessment, ProbeService probes,
            Map<UUID, SessionContext> sessions) throws Exception {
        List<AssessmentObservation> result = new ArrayList<>();
        for (TestResourceEntity resource : assessment.getResources()) {
            TestIdentityEntity owner = resource.getOwner();
            if (owner == null) continue;
            ProbeResponse ownerGet = probes.request(
                    assessment.getTargetApplication(), owner, resource, "GET", null, sessions);
            if (ownerGet.status() < 200 || ownerGet.status() >= 300
                    || ownerGet.responseLength() == 0) continue;
            Map<IdentityRole, Boolean> grants = new HashMap<>();
            for (AccessPolicyEntity policy : policies.findAllByResource_Id(resource.getId())) {
                grants.put(policy.getRole(), policy.isCanRead());
            }
            for (TestIdentityEntity identity : assessment.getTestIdentities()) {
                if (identity.getId().equals(owner.getId())
                        || grants.getOrDefault(identity.getRole(), false)) continue;
                ProbeResponse ownerRange = probes.request(
                        assessment.getTargetApplication(), owner, resource,
                        "GET", "bytes=0-63", sessions);
                ProbeResponse otherRange = probes.request(
                        assessment.getTargetApplication(), identity, resource,
                        "GET", "bytes=0-63", sessions);
                if (otherRange.status() == 206 && otherRange.responseLength() > 0) {
                    boolean exactPartialContent = ownerRange.status() == 206
                            && !ownerRange.truncated() && !otherRange.truncated()
                            && otherRange.sha256().equals(ownerRange.sha256());
                    result.add(observation(resource, identity, otherRange,
                            exactPartialContent ? FindingStatus.CONFIRMED : FindingStatus.POTENTIAL,
                            exactPartialContent ? 100 : 60,
                            exactPartialContent
                                    ? "Unauthorized Range request returned the same protected byte range as the owner."
                                    : "An unauthorized Range request returned partial content; byte-level comparison was inconclusive.",
                            "HTTP Range requests must enforce the same authorization as full-file GET requests."));
                }
                ProbeResponse head = probes.request(
                        assessment.getTargetApplication(), identity, resource,
                        "HEAD", null, sessions);
                if (head.status() >= 200 && head.status() < 300) {
                    result.add(observation(resource, identity, head,
                            FindingStatus.POTENTIAL, 45,
                            "An unauthorized HEAD request received a successful status; no file body was returned, so disclosure is not confirmed.",
                            "Authorize HEAD requests consistently with GET without exposing protected metadata."));
                }
            }
            inspectHeaders(resource, owner, ownerGet, result);
        }
        return result;
    }

    private void inspectHeaders(TestResourceEntity resource, TestIdentityEntity identity,
                                ProbeResponse response, List<AssessmentObservation> result) {
        JsonNode headers = response.responseEvidence().path("headers");
        List<String> missing = new ArrayList<>();
        if (headers.has("Cache-Control")) {
            String cache = headers.path("Cache-Control").asText().toLowerCase();
            if (!cache.contains("private") && !cache.contains("no-store")) {
                missing.add("Cache-Control is not private/no-store");
            }
        } else {
            missing.add("Cache-Control is absent");
        }
        if (!headers.has("Content-Disposition")) missing.add("Content-Disposition is absent");
        else if (headers.path("Content-Disposition").asText()
                .toLowerCase().contains("inline")) {
            missing.add("Content-Disposition permits inline rendering");
        }
        if (response.contentType().isBlank()) missing.add("Content-Type is absent");
        if (!"nosniff".equalsIgnoreCase(headers.path("X-Content-Type-Options").asText())) {
            missing.add("X-Content-Type-Options: nosniff is absent");
        }
        if (!missing.isEmpty()) {
            result.add(new AssessmentObservation(
                    module(), resource, identity, FindingSeverity.LOW, FindingStatus.POTENTIAL,
                    "File-delivery security headers need review",
                    "Protected downloads should use isolated caching and safe content handling",
                    String.join("; ", missing), 60,
                    "The response was assessed without following redirects; header recommendations depend on application context.",
                    "Shared caches or browsers may retain or misinterpret protected file responses.",
                    "Apply private/no-store caching for sensitive files, set a deliberate Content-Disposition, "
                            + "and use X-Content-Type-Options: nosniff.",
                    response.requestEvidence(), response.responseEvidence(), response.sha256()));
        }
    }

    private AssessmentObservation observation(TestResourceEntity resource,
                                              TestIdentityEntity identity,
                                              ProbeResponse response,
                                              FindingStatus status, int confidence,
                                              String actual, String remediation) {
        return new AssessmentObservation(
                module(), resource, identity, FindingSeverity.MEDIUM, status,
                "HTTP method authorization differs or may disclose protected metadata",
                "GET, HEAD and Range requests must enforce the same resource permission",
                actual, confidence, actual,
                "An unauthorized request may disclose file bytes or protected metadata.",
                remediation, response.requestEvidence(), response.responseEvidence(),
                response.sha256());
    }
}
