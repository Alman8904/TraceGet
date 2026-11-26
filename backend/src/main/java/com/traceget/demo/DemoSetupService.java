package com.traceget.demo;

import com.traceget.common.AuthenticationMethod;
import com.traceget.common.IdentityRole;
import com.traceget.dto.AccessPolicyRequest;
import com.traceget.dto.AuthenticationProfileRequest;
import com.traceget.dto.TargetApplicationRequest;
import com.traceget.dto.TestIdentityCreateRequest;
import com.traceget.dto.TestResourceRequest;
import com.traceget.dto.TestIdentityResponse;
import com.traceget.dto.TargetApplicationResponse;
import com.traceget.dto.TestResourceResponse;
import com.traceget.dto.IdentityRoleAssignmentRequest;
import com.traceget.common.IdentityStatus;
import com.traceget.service.IdentityManagementService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.context.annotation.Profile;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@Profile("dev")
public class DemoSetupService {
    private final IdentityManagementService identities;
    private final String baseUri;

    public DemoSetupService(IdentityManagementService identities,
                            @Value("${server.port:8080}") int port) {
        this.identities = identities;
        this.baseUri = "http://127.0.0.1:" + port;
    }

    public DemoSetupResponse setup(String requestedMode) {
        String mode = requestedMode.toLowerCase(java.util.Locale.ROOT);
        if (!mode.equals("secure") && !mode.equals("vulnerable")) {
            throw new IllegalArgumentException("Mode must be secure or vulnerable");
        }
        String targetName = "College Portal Demo (" + mode + ")";
        TargetApplicationResponse existingTarget = identities.listTargets().stream()
                .filter(row -> row.name().equals(targetName))
                .findFirst()
                .orElseGet(() -> identities.createTarget(new TargetApplicationRequest(
                        targetName, baseUri, 5000, 2_097_152L)));
        TargetApplicationResponse target = identities.updateTarget(existingTarget.id(),
                new TargetApplicationRequest(targetName, baseUri, 5000, 2_097_152L));

        Map<String, TestIdentityResponse> seeded = new LinkedHashMap<>();
        createIdentity(target.id(), seeded, "Student A", IdentityRole.STUDENT,
                "student-a-demo-token");
        createIdentity(target.id(), seeded, "Student B", IdentityRole.STUDENT,
                "student-b-demo-token");
        createIdentity(target.id(), seeded, "Employee", IdentityRole.EMPLOYEE,
                "employee-demo-token");
        createIdentity(target.id(), seeded, "Administrator", IdentityRole.ADMINISTRATOR,
                "admin-demo-token");
        TestIdentityResponse anonymous = identities.listIdentities(target.id()).stream()
                .filter(row -> row.name().equals("Anonymous")).findFirst()
                .orElseGet(() -> identities.createIdentity(target.id(),
                        new TestIdentityCreateRequest("Anonymous", IdentityRole.ANONYMOUS)));
        identities.assignRole(target.id(), anonymous.id(),
                new IdentityRoleAssignmentRequest(IdentityRole.ANONYMOUS, IdentityStatus.ACTIVE));
        seeded.put(anonymous.name(), anonymous);

        String prefix = "/demo/" + mode;
        List<TestResourceResponse> registered = List.of(
                createResource(target.id(), "Student A transcript", prefix + "/files/101",
                        seeded.get("Student A").id()),
                createResource(target.id(), "Student B transcript", prefix + "/files/102",
                        seeded.get("Student B").id()),
                createResource(target.id(), "Employee statement", prefix + "/files/201",
                        seeded.get("Employee").id()),
                createResource(target.id(), "Expired share link", prefix + "/share/expired-demo-link",
                        seeded.get("Student A").id()),
                createResource(target.id(), "Redirect endpoint", prefix + "/redirect",
                        seeded.get("Student A").id()));
        identities.configurePolicy(target.id(),
                registered.get(0).id(),
                new AccessPolicyRequest(IdentityRole.ADMINISTRATOR, true));
        identities.configurePolicy(target.id(),
                registered.get(1).id(),
                new AccessPolicyRequest(IdentityRole.ADMINISTRATOR, true));
        identities.configurePolicy(target.id(),
                registered.get(2).id(),
                new AccessPolicyRequest(IdentityRole.ADMINISTRATOR, true));
        return new DemoSetupResponse(mode, target.id(), targetName, baseUri,
                List.copyOf(seeded.keySet()),
                registered.stream().map(TestResourceResponse::resourcePath).toList());
    }

    private void createIdentity(java.util.UUID targetId,
                                Map<String, TestIdentityResponse> seeded,
                                String name, IdentityRole role, String token) {
        TestIdentityResponse identity = identities.listIdentities(targetId).stream()
                .filter(row -> row.name().equals(name)).findFirst()
                .orElseGet(() -> identities.createIdentity(targetId,
                        new TestIdentityCreateRequest(name, role)));
        identities.assignRole(targetId, identity.id(),
                new IdentityRoleAssignmentRequest(role, IdentityStatus.ACTIVE));
        identities.configureAuthentication(targetId, identity.id(),
                new AuthenticationProfileRequest(AuthenticationMethod.BEARER_TOKEN,
                        null, Map.of("token", token)));
        seeded.put(name, identity);
    }

    private TestResourceResponse createResource(java.util.UUID targetId, String name,
                                                String path, java.util.UUID owner) {
        TestResourceResponse resource = identities.listResources(targetId).stream()
                .filter(row -> row.resourcePath().equals(path)).findFirst()
                .orElseGet(() -> identities.createResource(targetId,
                        new TestResourceRequest(name, path, owner, null)));
        return identities.setResourceOwner(targetId, resource.id(), owner);
    }
}
