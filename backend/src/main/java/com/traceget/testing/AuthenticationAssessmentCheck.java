package com.traceget.testing;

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
public class AuthenticationAssessmentCheck implements AssessmentCheck {
    @Override
    public TestModule module() {
        return TestModule.AUTHENTICATION;
    }

    @Override
    public List<AssessmentObservation> execute(
            AssessmentEntity assessment, ProbeService probes,
            Map<UUID, SessionContext> sessions) throws Exception {
        List<TestIdentityEntity> anonymous = assessment.getTestIdentities().stream()
                .filter(identity -> identity.getRole() == IdentityRole.ANONYMOUS)
                .toList();
        if (anonymous.isEmpty()) {
            throw new UnsupportedOperationException(
                    "Authentication checks require an assigned anonymous identity");
        }
        List<AssessmentObservation> result = new ArrayList<>();
        for (TestResourceEntity resource : assessment.getResources()) {
            TestIdentityEntity owner = resource.getOwner();
            if (owner == null || owner.getRole() == IdentityRole.ANONYMOUS) continue;
            ProbeResponse protectedResponse = probes.request(
                    assessment.getTargetApplication(), owner, resource,
                    "GET", null, sessions);
            if (protectedResponse.status() < 200 || protectedResponse.status() >= 300
                    || protectedResponse.responseLength() == 0) continue;
            ProbeResponse invalidResponse = probes.requestWithInvalidAuthentication(
                    assessment.getTargetApplication(), owner, resource,
                    "GET", sessions);
            if (invalidResponse.status() >= 200 && invalidResponse.status() < 300
                    && invalidResponse.responseLength() > 0) {
                boolean sameFile = !protectedResponse.truncated()
                        && !invalidResponse.truncated()
                        && invalidResponse.sha256().equals(protectedResponse.sha256());
                result.add(new AssessmentObservation(
                        module(), resource, owner,
                        sameFile ? FindingSeverity.HIGH : FindingSeverity.MEDIUM,
                        sameFile ? FindingStatus.CONFIRMED : FindingStatus.POTENTIAL,
                        sameFile ? "Invalid authentication received protected file content"
                                : "Invalid authentication returned a non-empty response",
                        "Invalid credentials must be rejected before file delivery",
                        sameFile ? "Invalid-auth response matched the owner's SHA-256"
                                : "Invalid-auth request returned a successful non-empty response",
                        sameFile ? 100 : 55,
                        sameFile
                                ? "A separately created client with an invalid credential received the exact protected content."
                                : "The successful response differs from the protected baseline and needs content-level verification.",
                        "Invalid or forged credentials may be accepted for protected file access.",
                        "Validate credentials and session state before serving file content.",
                        invalidResponse.requestEvidence(), invalidResponse.responseEvidence(),
                        invalidResponse.sha256()));
            }
            for (TestIdentityEntity anonymousIdentity : anonymous) {
                ProbeResponse publicResponse = probes.request(
                        assessment.getTargetApplication(), anonymousIdentity, resource,
                        "GET", null, sessions);
                if (publicResponse.status() < 200 || publicResponse.status() >= 300
                        || publicResponse.responseLength() == 0) continue;
                boolean sameFile = !publicResponse.truncated()
                        && !protectedResponse.truncated()
                        && publicResponse.sha256().equals(protectedResponse.sha256());
                result.add(new AssessmentObservation(
                        module(), resource, anonymousIdentity,
                        sameFile ? FindingSeverity.HIGH : FindingSeverity.MEDIUM,
                        sameFile ? FindingStatus.CONFIRMED : FindingStatus.POTENTIAL,
                        sameFile ? "Unauthenticated request received protected file content"
                                : "Unauthenticated request returned a non-empty response",
                        "Protected resources should require an authenticated, authorized identity",
                        sameFile ? "Anonymous response matched the owner's SHA-256"
                                : "Anonymous request returned a successful response whose content differs from the owner's",
                        sameFile ? 100 : 55,
                        sameFile
                                ? "The anonymous identity received the identical non-empty content served to the resource owner."
                                : "A successful response does not prove that protected content was disclosed.",
                        "Unauthenticated users may access a protected file.",
                        "Require authentication and enforce authorization for every file request.",
                        publicResponse.requestEvidence(), publicResponse.responseEvidence(),
                        publicResponse.sha256()));
            }
        }
        return result;
    }
}
