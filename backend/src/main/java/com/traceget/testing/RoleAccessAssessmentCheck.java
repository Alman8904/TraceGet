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
public class RoleAccessAssessmentCheck implements AssessmentCheck {
    private final AccessPolicyRepository policies;

    public RoleAccessAssessmentCheck(AccessPolicyRepository policies) {
        this.policies = policies;
    }

    @Override
    public TestModule module() {
        return TestModule.ROLE_ACCESS;
    }

    @Override
    public List<AssessmentObservation> execute(
            AssessmentEntity assessment, ProbeService probes,
            Map<UUID, SessionContext> sessions) throws Exception {
        List<AssessmentObservation> result = new ArrayList<>();
        for (TestResourceEntity resource : assessment.getResources()) {
            TestIdentityEntity owner = resource.getOwner();
            if (owner == null) continue;
            ProbeResponse ownerResponse = probes.request(
                    assessment.getTargetApplication(), owner, resource,
                    "GET", null, sessions);
            if (ownerResponse.status() < 200 || ownerResponse.status() >= 300
                    || ownerResponse.responseLength() == 0 || ownerResponse.truncated()) continue;
            Map<IdentityRole, Boolean> grants = new HashMap<>();
            for (AccessPolicyEntity policy : policies.findAllByResource_Id(resource.getId())) {
                grants.put(policy.getRole(), policy.isCanRead());
            }
            for (TestIdentityEntity identity : assessment.getTestIdentities()) {
                if (identity.getRole() == owner.getRole()) continue;
                boolean allowed = grants.getOrDefault(identity.getRole(), false);
                if (allowed) continue;
                ProbeResponse response = probes.request(
                        assessment.getTargetApplication(), identity, resource,
                        "GET", null, sessions);
                if (response.status() < 200 || response.status() >= 300
                        || response.responseLength() == 0) continue;
                boolean sameContent = response.sha256().equals(ownerResponse.sha256());
                sameContent &= !response.truncated();
                result.add(new AssessmentObservation(
                        module(), resource, identity, FindingSeverity.HIGH,
                        sameContent ? FindingStatus.CONFIRMED : FindingStatus.POTENTIAL,
                        "Role without a read grant accessed a resource",
                        "Only the owner or an explicitly granted role may read this resource",
                        sameContent ? "Unauthorized role received the owner's file hash"
                                : "Unauthorized role received a successful non-empty response",
                        sameContent ? 100 : 55,
                        "The expected role permission was derived from the configured access policy.",
                        "A lower-privileged role may access another role's protected files.",
                        "Enforce role and resource-level permission checks server-side.",
                        response.requestEvidence(), response.responseEvidence(), response.sha256()));
            }
        }
        return result;
    }
}
