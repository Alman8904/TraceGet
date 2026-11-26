package com.traceget.testing;

import com.fasterxml.jackson.databind.JsonNode;
import com.traceget.authentication.SessionContext;
import com.traceget.common.FindingSeverity;
import com.traceget.common.FindingStatus;
import com.traceget.common.IdentityRole;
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
public class CacheIsolationAssessmentCheck implements AssessmentCheck {
    @Override
    public TestModule module() {
        return TestModule.CACHE_ISOLATION;
    }

    @Override
    public List<AssessmentObservation> execute(
            AssessmentEntity assessment, ProbeService probes,
            Map<UUID, SessionContext> sessions) throws Exception {
        List<AssessmentObservation> findings = new ArrayList<>();
        for (TestResourceEntity resource : assessment.getResources()) {
            TestIdentityEntity owner = resource.getOwner();
            if (owner == null || owner.getRole() == IdentityRole.ANONYMOUS) continue;
            ProbeResponse response = probes.request(
                    assessment.getTargetApplication(), owner, resource,
                    "GET", null, sessions);
            if (response.status() < 200 || response.status() >= 300
                    || response.responseLength() == 0) continue;
            JsonNode headers = response.responseEvidence().path("headers");
            String cacheControl = headers.path("Cache-Control").asText().toLowerCase();
            String vary = headers.path("Vary").asText().toLowerCase();
            boolean riskyCache = !cacheControl.contains("private")
                    && !cacheControl.contains("no-store");
            boolean noIdentityVary = !vary.contains("cookie")
                    && !vary.contains("authorization");
            if (riskyCache && noIdentityVary) {
                findings.add(new AssessmentObservation(
                        module(), resource, owner, FindingSeverity.MEDIUM,
                        FindingStatus.POTENTIAL,
                        "Protected response may be shared by an intermediary cache",
                        "Identity-specific file responses should not be shared across users",
                        "Successful protected response lacks private/no-store and does not vary "
                                + "on Cookie or Authorization",
                        65,
                        "This is a cache-configuration indicator, not proof that another identity received cached content.",
                        "A shared cache could disclose one user's file to another user.",
                        "Use Cache-Control: private, no-store for sensitive file responses and verify "
                                + "identity isolation through the actual deployment's cache path.",
                        response.requestEvidence(), response.responseEvidence(), response.sha256()));
            }
        }
        return findings;
    }
}
