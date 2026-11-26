package com.traceget.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.traceget.authentication.CredentialEncryptionService;
import com.traceget.authentication.SessionContext;
import com.traceget.authentication.SessionContextFactory;
import com.traceget.common.AssessmentStatus;
import com.traceget.common.AuthenticationMethod;
import com.traceget.common.IdentityRole;
import com.traceget.common.IdentityStatus;
import com.traceget.dto.AccessPolicyRequest;
import com.traceget.dto.AccessPolicyResponse;
import com.traceget.dto.AssessmentIdentityResponse;
import com.traceget.dto.AuthenticationProfileRequest;
import com.traceget.dto.AuthenticationProfileResponse;
import com.traceget.dto.AuthenticationTestResponse;
import com.traceget.dto.IdentityRoleAssignmentRequest;
import com.traceget.dto.TargetApplicationRequest;
import com.traceget.dto.TargetApplicationResponse;
import com.traceget.dto.TestIdentityCreateRequest;
import com.traceget.dto.TestIdentityRequest;
import com.traceget.dto.TestIdentityResponse;
import com.traceget.dto.TestResourceRequest;
import com.traceget.dto.TestResourceResponse;
import com.traceget.entity.AccessPolicyEntity;
import com.traceget.entity.AssessmentEntity;
import com.traceget.entity.AuthenticationProfileEntity;
import com.traceget.entity.TargetApplicationEntity;
import com.traceget.entity.TestIdentityEntity;
import com.traceget.entity.TestResourceEntity;
import com.traceget.repository.AccessPolicyRepository;
import com.traceget.repository.AssessmentRepository;
import com.traceget.repository.AuthenticationProfileRepository;
import com.traceget.repository.TargetApplicationRepository;
import com.traceget.repository.TestIdentityRepository;
import com.traceget.repository.TestResourceRepository;
import jakarta.persistence.EntityNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

@Service
public class IdentityManagementService {
    private static final Pattern HEADER_NAME =
            Pattern.compile("[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}");
    private static final Set<String> FORBIDDEN_HEADERS = Set.of(
            "authorization", "cookie", "host", "content-length", "connection",
            "keep-alive", "proxy-authenticate", "proxy-authorization",
            "proxy-connection", "set-cookie", "te", "trailer",
            "transfer-encoding", "upgrade");

    private final TargetApplicationRepository targets;
    private final TestIdentityRepository identities;
    private final AuthenticationProfileRepository profiles;
    private final TestResourceRepository resources;
    private final AccessPolicyRepository policies;
    private final AssessmentRepository assessments;
    private final CredentialEncryptionService encryption;
    private final SessionContextFactory sessionContexts;
    private final ObjectMapper objectMapper;

    public IdentityManagementService(
            TargetApplicationRepository targets,
            TestIdentityRepository identities,
            AuthenticationProfileRepository profiles,
            TestResourceRepository resources,
            AccessPolicyRepository policies,
            AssessmentRepository assessments,
            CredentialEncryptionService encryption,
            SessionContextFactory sessionContexts,
            ObjectMapper objectMapper) {
        this.targets = targets;
        this.identities = identities;
        this.profiles = profiles;
        this.resources = resources;
        this.policies = policies;
        this.assessments = assessments;
        this.encryption = encryption;
        this.sessionContexts = sessionContexts;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public TargetApplicationResponse createTarget(TargetApplicationRequest request) {
        URI uri = validateTargetUri(request.baseUri());
        TargetApplicationEntity saved = targets.save(
                new TargetApplicationEntity(request.name().trim(), uri.toString()));
        saved.update(request.name().trim(), uri.toString(),
                request.requestTimeoutMs() == null ? 5000 : request.requestTimeoutMs(),
                request.maxResponseBytes() == null
                        ? 2_097_152 : request.maxResponseBytes());
        return targetResponse(saved);
    }

    @Transactional
    public TargetApplicationResponse updateTarget(
            UUID targetId, TargetApplicationRequest request) {
        TargetApplicationEntity target = requireTarget(targetId);
        URI uri = validateTargetUri(request.baseUri());
        target.update(request.name().trim(), uri.toString(),
                request.requestTimeoutMs() == null ? target.getRequestTimeoutMs()
                        : request.requestTimeoutMs(),
                request.maxResponseBytes() == null ? target.getMaxResponseBytes()
                        : request.maxResponseBytes());
        return targetResponse(target);
    }

    @Transactional
    public void deleteTarget(UUID targetId) {
        targets.delete(requireTarget(targetId));
    }

    @Transactional(readOnly = true)
    public List<TargetApplicationResponse> listTargets() {
        return targets.findAll().stream().map(IdentityManagementService::targetResponse).toList();
    }

    @Transactional(readOnly = true)
    public TargetApplicationResponse getTarget(UUID targetId) {
        return targetResponse(requireTarget(targetId));
    }

    @Transactional
    public AssessmentIdentityResponse createAssessment(UUID targetId) {
        TargetApplicationEntity target = requireTarget(targetId);
        AssessmentEntity assessment = new AssessmentEntity(AssessmentStatus.QUEUED);
        assessment.assignIdentities(target, Set.of());
        AssessmentEntity saved = assessments.save(assessment);
        return new AssessmentIdentityResponse(
                saved.getId(), targetId, List.of());
    }

    @Transactional(readOnly = true)
    public AssessmentIdentityResponse getAssessmentIdentities(
            UUID targetId, UUID assessmentId) {
        AssessmentEntity assessment = assessments
                .findByIdAndTargetApplication_Id(assessmentId, targetId)
                .orElseThrow(() -> new EntityNotFoundException(
                        "Assessment was not found for this target"));
        return new AssessmentIdentityResponse(
                assessmentId, targetId, assessment.getTestIdentities().stream()
                        .map(this::identityResponse)
                        .sorted(java.util.Comparator.comparing(TestIdentityResponse::name))
                        .toList());
    }

    @Transactional
    public TestIdentityResponse createIdentity(
            UUID targetId, TestIdentityCreateRequest request) {
        TargetApplicationEntity target = requireTarget(targetId);
        TestIdentityEntity saved = identities.save(
                new TestIdentityEntity(target, request.name().trim(), request.role()));
        return identityResponse(saved);
    }

    @Transactional(readOnly = true)
    public List<TestIdentityResponse> listIdentities(UUID targetId) {
        requireTarget(targetId);
        return identities.findAllByTargetApplication_Id(targetId).stream()
                .map(this::identityResponse).toList();
    }

    @Transactional
    public AssessmentIdentityResponse assignAssessmentIdentities(
            UUID targetId, UUID assessmentId, List<UUID> identityIds) {
        TargetApplicationEntity target = requireTarget(targetId);
        AssessmentEntity assessment = assessments.findById(assessmentId)
                .orElseThrow(() -> new EntityNotFoundException(
                        "Assessment was not found"));
        if (assessment.getStatus() != AssessmentStatus.QUEUED) {
            throw new IllegalArgumentException(
                    "Identities can only be assigned before an assessment starts");
        }
        if (assessment.getTargetApplication() != null
                && !assessment.getTargetApplication().getId().equals(targetId)) {
            throw new IllegalArgumentException(
                    "Assessment belongs to a different target application");
        }
        if (identityIds.stream().distinct().count() != identityIds.size()) {
            throw new IllegalArgumentException(
                    "An identity may only be assigned once to an assessment");
        }
        java.util.Set<TestIdentityEntity> selected = identityIds.stream()
                .map(identityId -> requireIdentity(targetId, identityId))
                .collect(java.util.stream.Collectors.toSet());
        if (selected.stream().anyMatch(
                identity -> identity.getStatus() != IdentityStatus.ACTIVE)) {
            throw new IllegalArgumentException(
                    "Disabled identities cannot be assigned to an assessment");
        }
        assessment.assignIdentities(target, selected);
        return new AssessmentIdentityResponse(
                assessmentId, targetId, selected.stream()
                        .map(this::identityResponse).toList());
    }

    @Transactional(readOnly = true)
    public TestIdentityResponse getIdentity(UUID targetId, UUID identityId) {
        return identityResponse(requireIdentity(targetId, identityId));
    }

    @Transactional
    public TestIdentityResponse updateIdentity(
            UUID targetId, UUID identityId, TestIdentityRequest request) {
        TestIdentityEntity identity = requireIdentity(targetId, identityId);
        identity.update(request.name().trim(), request.role(), request.status());
        if (request.role() == IdentityRole.ANONYMOUS) {
            profiles.deleteById(identityId);
        }
        return identityResponse(identity);
    }

    @Transactional
    public TestIdentityResponse assignRole(
            UUID targetId, UUID identityId, IdentityRoleAssignmentRequest request) {
        TestIdentityEntity identity = requireIdentity(targetId, identityId);
        identity.update(identity.getName(), request.role(), request.status());
        if (request.role() == IdentityRole.ANONYMOUS) {
            profiles.deleteById(identityId);
        }
        return identityResponse(identity);
    }

    @Transactional
    public void deleteIdentity(UUID targetId, UUID identityId) {
        TestIdentityEntity identity = requireIdentity(targetId, identityId);
        identities.delete(identity);
    }

    @Transactional
    public AuthenticationProfileResponse configureAuthentication(
            UUID targetId, UUID identityId, AuthenticationProfileRequest request) {
        TestIdentityEntity identity = requireIdentity(targetId, identityId);
        if (identity.getRole() == IdentityRole.ANONYMOUS) {
            throw new IllegalArgumentException(
                    "Anonymous identities cannot have authentication credentials");
        }
        String headerName = validateProfile(request.method(), request.headerName(),
                request.credentials());
        byte[] serialized = serializeCredentials(request.credentials());
        byte[] encrypted;
        try {
            encrypted = encryption.encrypt(serialized);
        } finally {
            java.util.Arrays.fill(serialized, (byte) 0);
        }
        try {
            AuthenticationProfileEntity profile = profiles.findById(identityId)
                    .map(existing -> {
                        existing.update(request.method(), headerName, encrypted);
                        return existing;
                    })
                    .orElseGet(() -> new AuthenticationProfileEntity(
                            identityId, request.method(), headerName, encrypted));
            profiles.save(profile);
            return profileResponse(profile);
        } finally {
            java.util.Arrays.fill(encrypted, (byte) 0);
        }
    }

    @Transactional(readOnly = true)
    public AuthenticationProfileResponse getAuthentication(UUID targetId, UUID identityId) {
        requireIdentity(targetId, identityId);
        return profiles.findById(identityId)
                .map(this::profileResponse)
                .orElseThrow(() -> new EntityNotFoundException(
                        "Authentication profile was not found"));
    }

    @Transactional
    public void deleteAuthentication(UUID targetId, UUID identityId) {
        requireIdentity(targetId, identityId);
        profiles.deleteById(identityId);
    }

    public AuthenticationTestResponse testAuthentication(UUID targetId, UUID identityId) {
        TestIdentityEntity identity = requireIdentity(targetId, identityId);
        try {
            SessionContext session = sessionContexts.create(identity);
            URI targetUri = URI.create(identity.getTargetApplication().getBaseUri());
            HttpResponse<Void> response =
                    sessionContexts.sendGet(identityId, session, targetUri);
            int status = response.statusCode();
            boolean valid = status >= 200 && status < 300;
            return new AuthenticationTestResponse(
                    identityId, valid, status,
                    valid ? "Target accepted the authentication request"
                            : (status == 401 || status == 403
                                    ? "Target rejected the configured authentication"
                                    : "Target response did not confirm authentication"));
        } catch (IllegalStateException exception) {
            return new AuthenticationTestResponse(
                    identityId, false, 0, "Authentication configuration is invalid");
        } catch (IllegalArgumentException | SecurityException exception) {
            return new AuthenticationTestResponse(
                    identityId, false, 0, "Authentication configuration is invalid");
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return new AuthenticationTestResponse(
                    identityId, false, 0, "Authentication test was interrupted");
        } catch (java.io.IOException exception) {
            return new AuthenticationTestResponse(
                    identityId, false, 0, "Target could not be reached");
        }
    }

    @Transactional
    public TestResourceResponse createResource(
            UUID targetId, TestResourceRequest request) {
        TargetApplicationEntity target = requireTarget(targetId);
        String path = validateResourcePath(request.resourcePath());
        TestIdentityEntity owner = request.ownerIdentityId() == null
                ? null : requireIdentity(targetId, request.ownerIdentityId());
        TestResourceEntity saved = resources.save(new TestResourceEntity(
                target, request.name().trim(), path, owner, request.expectedSha256()));
        return resourceResponse(saved);
    }

    @Transactional(readOnly = true)
    public List<TestResourceResponse> listResources(UUID targetId) {
        requireTarget(targetId);
        return resources.findAllByTargetApplication_Id(targetId).stream()
                .map(IdentityManagementService::resourceResponse).toList();
    }

    @Transactional
    public TestResourceResponse updateResource(UUID targetId, UUID resourceId,
                                               TestResourceRequest request) {
        TestResourceEntity resource = requireResource(targetId, resourceId);
        String path = validateResourcePath(request.resourcePath());
        TestIdentityEntity owner = request.ownerIdentityId() == null
                ? null : requireIdentity(targetId, request.ownerIdentityId());
        resource.update(request.name().trim(), path, owner, request.expectedSha256());
        return resourceResponse(resource);
    }

    @Transactional
    public void deleteResource(UUID targetId, UUID resourceId) {
        resources.delete(requireResource(targetId, resourceId));
    }

    @Transactional
    public TestResourceResponse setResourceOwner(
            UUID targetId, UUID resourceId, UUID ownerIdentityId) {
        TestResourceEntity resource = requireResource(targetId, resourceId);
        TestIdentityEntity owner = ownerIdentityId == null
                ? null : requireIdentity(targetId, ownerIdentityId);
        resource.setOwner(owner);
        return resourceResponse(resource);
    }

    @Transactional
    public AccessPolicyResponse configurePolicy(
            UUID targetId, UUID resourceId, AccessPolicyRequest request) {
        TestResourceEntity resource = requireResource(targetId, resourceId);
        AccessPolicyEntity policy = policies.findByResource_IdAndRole(
                        resourceId, request.role())
                .map(existing -> {
                    existing.update(request.canRead());
                    return existing;
                })
                .orElseGet(() -> new AccessPolicyEntity(
                        resource, request.role(), request.canRead()));
        return policyResponse(policies.save(policy));
    }

    @Transactional(readOnly = true)
    public List<AccessPolicyResponse> listPolicies(UUID targetId, UUID resourceId) {
        requireResource(targetId, resourceId);
        return policies.findAllByResource_Id(resourceId).stream()
                .map(IdentityManagementService::policyResponse).toList();
    }

    private TestIdentityResponse identityResponse(TestIdentityEntity identity) {
        return new TestIdentityResponse(
                identity.getId(),
                identity.getTargetApplication().getId(),
                identity.getName(),
                identity.getRole(),
                identity.getStatus(),
                profiles.existsById(identity.getId()));
    }

    private static TargetApplicationResponse targetResponse(TargetApplicationEntity target) {
        return new TargetApplicationResponse(target.getId(), target.getName(),
                target.getBaseUri(), target.getRequestTimeoutMs(),
                target.getMaxResponseBytes());
    }

    private AuthenticationProfileResponse profileResponse(
            AuthenticationProfileEntity profile) {
        return new AuthenticationProfileResponse(
                profile.getIdentityId(), profile.getMethod(),
                profile.getHeaderName(), true);
    }

    private static TestResourceResponse resourceResponse(TestResourceEntity resource) {
        return new TestResourceResponse(
                resource.getId(), resource.getTargetApplication().getId(),
                resource.getName(), resource.getResourcePath(),
                resource.getOwner() == null ? null : resource.getOwner().getId(),
                resource.getExpectedSha256());
    }

    private static AccessPolicyResponse policyResponse(AccessPolicyEntity policy) {
        return new AccessPolicyResponse(
                policy.getId(), policy.getResource().getId(),
                policy.getRole(), policy.isCanRead());
    }

    private TargetApplicationEntity requireTarget(UUID targetId) {
        return targets.findById(targetId).orElseThrow(
                () -> new EntityNotFoundException("Target application was not found"));
    }

    private TestIdentityEntity requireIdentity(UUID targetId, UUID identityId) {
        return identities.findByIdAndTargetApplication_Id(identityId, targetId)
                .orElseThrow(() -> new EntityNotFoundException(
                        "Test identity was not found for this target"));
    }

    private TestResourceEntity requireResource(UUID targetId, UUID resourceId) {
        return resources.findByIdAndTargetApplication_Id(resourceId, targetId)
                .orElseThrow(() -> new EntityNotFoundException(
                        "Test resource was not found for this target"));
    }

    private static URI validateTargetUri(String value) {
        try {
            URI uri = URI.create(value.trim());
            if (uri.getHost() == null || uri.getUserInfo() != null
                    || uri.getQuery() != null || uri.getFragment() != null
                    || (!"http".equalsIgnoreCase(uri.getScheme())
                        && !"https".equalsIgnoreCase(uri.getScheme()))
                    || !(uri.getHost().equalsIgnoreCase("localhost")
                        || uri.getHost().equals("127.0.0.1")
                        || uri.getHost().equals("::1")
                        || uri.getHost().equals("[::1]"))) {
                throw new IllegalArgumentException();
            }
            return uri;
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException(
                    "Target base URI must be an HTTP(S) URL without user info, query or fragment");
        }
    }

    private static String validateResourcePath(String path) {
        String trimmed = path.trim();
        if (!trimmed.startsWith("/") || trimmed.startsWith("//")
                || trimmed.contains("\\") || trimmed.contains("\r")
                || trimmed.contains("\n")) {
            throw new IllegalArgumentException(
                    "Resource path must be a same-origin absolute path");
        }
        URI parsed = URI.create(trimmed);
        if (parsed.isAbsolute() || parsed.getRawAuthority() != null
                || parsed.getRawQuery() != null || parsed.getFragment() != null) {
            throw new IllegalArgumentException(
                    "Resource path must not specify another origin or query data");
        }
        return trimmed;
    }

    private static String validateProfile(
            AuthenticationMethod method, String headerName,
            Map<String, String> credentials) {
        credentials.forEach((name, value) -> {
            if (name == null || value == null || value.isBlank()
                    || value.contains("\r") || value.contains("\n")) {
                throw new IllegalArgumentException(
                        "Authentication credentials contain an invalid value");
            }
        });
        return switch (method) {
            case SESSION_COOKIE -> {
                requireCredentialKeys(credentials, Set.of("cookie"));
                yield null;
            }
            case BEARER_TOKEN -> {
                requireCredentialKeys(credentials, Set.of("token"));
                yield null;
            }
            case CUSTOM_HEADER -> {
                requireCredentialKeys(credentials, Set.of("value"));
                if (headerName == null || !HEADER_NAME.matcher(headerName).matches()
                        || FORBIDDEN_HEADERS.contains(
                                headerName.toLowerCase(Locale.ROOT))) {
                    throw new IllegalArgumentException(
                            "Custom authentication header name is invalid or reserved");
                }
                yield headerName;
            }
        };
    }

    private static void requireCredentialKeys(
            Map<String, String> credentials, Set<String> expected) {
        if (!credentials.keySet().equals(expected)) {
            throw new IllegalArgumentException(
                    "Authentication profile has unexpected credential fields");
        }
    }

    private byte[] serializeCredentials(Map<String, String> credentials) {
        try {
            return objectMapper.writeValueAsBytes(credentials);
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not encode authentication credentials");
        }
    }
}
