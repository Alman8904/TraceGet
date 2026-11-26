package com.traceget.testing;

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
public class AuthorizationAssessmentCheck implements AssessmentCheck {
    private final AccessPolicyRepository policies;

    public AuthorizationAssessmentCheck(AccessPolicyRepository policies) {
        this.policies = policies;
    }

    @Override
    public TestModule module() {
        return TestModule.IDOR_BOLA;
    }

    @Override
    public List<AssessmentObservation> execute(
            AssessmentEntity assessment, ProbeService probes,
            Map<UUID, SessionContext> sessions) throws Exception {
        List<AssessmentObservation> observations = new ArrayList<>();
        for (TestResourceEntity resource : assessment.getResources()) {
            if (resource.getOwner() == null) continue;
            TestIdentityEntity owner = resource.getOwner();
            ProbeResponse baseline = probes.request(
                    assessment.getTargetApplication(), owner, resource,
                    "GET", null, sessions);
            if (baseline.status() < 200 || baseline.status() >= 300
                    || baseline.responseLength() == 0 || baseline.truncated()) {
                continue;
            }
            Map<IdentityRole, Boolean> rolePermissions = new HashMap<>();
            for (AccessPolicyEntity policy
                    : policies.findAllByResource_Id(resource.getId())) {
                rolePermissions.put(policy.getRole(), policy.isCanRead());
            }
            for (TestIdentityEntity identity : assessment.getTestIdentities()) {
                if (identity.getId().equals(owner.getId())) continue;
                boolean expectedAccess = rolePermissions.getOrDefault(
                        identity.getRole(), false);
                ProbeResponse actual = probes.request(
                        assessment.getTargetApplication(), identity, resource,
                        "GET", null, sessions);
                boolean sameProtectedContent = actual.status() >= 200
                        && actual.status() < 300
                        && actual.responseLength() > 0
                        && !actual.truncated()
                        && actual.sha256().equals(baseline.sha256());
                if (!expectedAccess && sameProtectedContent) {
                    observations.add(new AssessmentObservation(
                            module(), resource, identity, FindingSeverity.HIGH,
                            FindingStatus.CONFIRMED,
                            "Cross-identity access returned protected file content",
                            "A non-owner without an explicit read grant must not receive the owner's content",
                            "Received the same non-empty SHA-256 response as the owner ("
                                    + actual.sha256() + ")",
                            100,
                            "The configured owner received content with a restricted identity, "
                                    + "and an unauthorized identity received the identical file hash.",
                            "A user may retrieve another account's protected file.",
                            "Enforce ownership and resource-level permissions on every file request.",
                            actual.requestEvidence(), actual.responseEvidence(), actual.sha256()));
                } else if (!expectedAccess && actual.status() >= 200
                        && actual.status() < 300 && actual.responseLength() > 0) {
                    observations.add(new AssessmentObservation(
                            module(), resource, identity, FindingSeverity.MEDIUM,
                            FindingStatus.POTENTIAL,
                            "Unexpected non-owner response requires verification",
                            "A non-owner without a read grant should be denied",
                            "Received a successful non-empty response with content different "
                                    + "from the owner's baseline",
                            55,
                            "A successful response alone does not establish protected-content disclosure.",
                            "If the response contains the protected file, other users could access it.",
                            "Compare the returned file digest to a known controlled-resource digest "
                                    + "and enforce object-level authorization.",
                            actual.requestEvidence(), actual.responseEvidence(), actual.sha256()));
                }
            }
        }
        return observations;
    }
}
