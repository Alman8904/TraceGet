package com.traceget.testing;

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
public class SharingLinkAssessmentCheck implements AssessmentCheck {
    private static final String DEMO_PROOF =
            "Expired synthetic sharing link still grants access.";

    @Override
    public TestModule module() {
        return TestModule.SHARING_LINK;
    }

    @Override
    public List<AssessmentObservation> execute(
            AssessmentEntity assessment, ProbeService probes,
            Map<UUID, SessionContext> sessions) throws Exception {
        List<AssessmentObservation> findings = new ArrayList<>();
            boolean supportedLinkFound = false;
            for (TestResourceEntity resource : assessment.getResources()) {
                if (!resource.getResourcePath().contains("/share/expired-demo-link")) continue;
                supportedLinkFound = true;
                TestIdentityEntity identity = resource.getOwner();
            if (identity == null) continue;
            ProbeResponse response = probes.request(
                    assessment.getTargetApplication(), identity, resource,
                    "GET", null, sessions);
            if (response.status() >= 200 && response.status() < 300
                    && response.boundedText().contains(DEMO_PROOF)) {
                findings.add(new AssessmentObservation(
                        module(), resource, identity, FindingSeverity.HIGH,
                        FindingStatus.CONFIRMED,
                        "Expired synthetic sharing link still grants access",
                        "The controlled demonstration link is expired and should return a denial",
                        "The local demo endpoint returned its explicit expired-link proof message",
                        100,
                        "This test only confirms the bundled local demonstration endpoint's known expired-link fixture; "
                                + "it does not infer expiry from arbitrary URLs.",
                        "A revoked or expired share link may continue to disclose a protected file.",
                        "Validate expiry and revocation server-side on every share-link request.",
                        response.requestEvidence(), response.responseEvidence(), response.sha256()));
            }
        }
        if (!supportedLinkFound) {
            throw new UnsupportedOperationException(
                    "Only the bundled expired-link fixture is supported");
        }
        return findings;
    }
}
