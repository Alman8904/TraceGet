package com.traceget.authentication;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import com.traceget.common.AuthenticationMethod;
import com.traceget.common.IdentityRole;
import com.traceget.dto.AuthenticationProfileRequest;
import com.traceget.dto.AuthenticationProfileResponse;
import com.traceget.entity.AuthenticationProfileEntity;
import com.traceget.entity.TargetApplicationEntity;
import com.traceget.entity.TestIdentityEntity;
import com.traceget.repository.AccessPolicyRepository;
import com.traceget.repository.AssessmentRepository;
import com.traceget.repository.AuthenticationProfileRepository;
import com.traceget.repository.TargetApplicationRepository;
import com.traceget.repository.TestIdentityRepository;
import com.traceget.repository.TestResourceRepository;
import com.traceget.service.IdentityManagementService;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.test.util.ReflectionTestUtils;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AuthenticationHandlingTest {
    private static final String TEST_TOKEN = "test-token-must-not-be-exposed";

    @Test
    void rejectedBearerTokenIsReportedAsInvalid() throws Exception {
        HttpServer server = HttpServer.create(
                new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/private", exchange -> {
            exchange.getRequestBody().close();
            exchange.sendResponseHeaders(401, -1);
            exchange.close();
        });
        server.start();
        try {
            UUID targetId = UUID.randomUUID();
            UUID identityId = UUID.randomUUID();
            TargetApplicationEntity target = new TargetApplicationEntity(
                    "fixture", "http://127.0.0.1:"
                    + server.getAddress().getPort() + "/private");
            TestIdentityEntity identity = new TestIdentityEntity(
                    target, "invalid-bearer", IdentityRole.STUDENT);
            ReflectionTestUtils.setField(identity, "id", identityId);

            CredentialEncryptionService encryption = encryptionService();
            ObjectMapper mapper = new ObjectMapper();
            AuthenticationProfileEntity profile = new AuthenticationProfileEntity(
                    identityId, AuthenticationMethod.BEARER_TOKEN, null,
                    encryption.encrypt(mapper.writeValueAsBytes(
                            Map.of("token", TEST_TOKEN))));
            AuthenticationProfileRepository profiles =
                    mock(AuthenticationProfileRepository.class);
            when(profiles.findById(identityId)).thenReturn(Optional.of(profile));
            TestIdentityRepository identities = mock(TestIdentityRepository.class);
            when(identities.findByIdAndTargetApplication_Id(identityId, targetId))
                    .thenReturn(Optional.of(identity));

            IdentityManagementService service = service(
                    identities, profiles, encryption, mapper);
            var result = service.testAuthentication(targetId, identityId);

            assertFalse(result.valid());
            org.junit.jupiter.api.Assertions.assertEquals(401, result.statusCode());
            assertFalse(result.message().contains(TEST_TOKEN));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void authenticationProfileResponseAndLogsNeverContainCredentialValues()
            throws Exception {
        UUID targetId = UUID.randomUUID();
        UUID identityId = UUID.randomUUID();
        TargetApplicationEntity target =
                new TargetApplicationEntity("fixture", "https://delivery.example.test");
        TestIdentityEntity identity =
                new TestIdentityEntity(target, "bearer", IdentityRole.STUDENT);
        ReflectionTestUtils.setField(identity, "id", identityId);

        TestIdentityRepository identities = mock(TestIdentityRepository.class);
        when(identities.findByIdAndTargetApplication_Id(identityId, targetId))
                .thenReturn(Optional.of(identity));
        AuthenticationProfileRepository profiles =
                mock(AuthenticationProfileRepository.class);
        when(profiles.findById(identityId)).thenReturn(Optional.empty());
        java.util.concurrent.atomic.AtomicReference<AuthenticationProfileEntity> savedProfile =
                new java.util.concurrent.atomic.AtomicReference<>();
        when(profiles.save(any())).thenAnswer(invocation -> {
            AuthenticationProfileEntity profile = invocation.getArgument(0);
            savedProfile.set(profile);
            return profile;
        });

        CredentialEncryptionService encryption = encryptionService();
        IdentityManagementService service = service(
                identities, profiles, encryption, new ObjectMapper());
        Logger logger = (Logger) LoggerFactory.getLogger(IdentityManagementService.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            AuthenticationProfileResponse response = service.configureAuthentication(
                    targetId, identityId,
                    new AuthenticationProfileRequest(
                            AuthenticationMethod.BEARER_TOKEN,
                            null, Map.of("token", TEST_TOKEN)));

            String json = new ObjectMapper().writeValueAsString(response);
            assertFalse(json.contains(TEST_TOKEN));
            assertNotEquals(TEST_TOKEN, response.toString());
            assertTrue(appender.list.stream()
                    .noneMatch(event -> event.getFormattedMessage().contains(TEST_TOKEN)));
            AuthenticationProfileEntity stored = savedProfile.get();
            org.junit.jupiter.api.Assertions.assertNotNull(stored);
            assertFalse(new String(stored.getEncryptedCredentials(),
                    StandardCharsets.UTF_8).contains(TEST_TOKEN));
        } finally {
            logger.detachAppender(appender);
            appender.stop();
        }
    }

    private static IdentityManagementService service(
            TestIdentityRepository identities,
            AuthenticationProfileRepository profiles,
            CredentialEncryptionService encryption,
            ObjectMapper mapper) {
        return new IdentityManagementService(
                mock(TargetApplicationRepository.class),
                identities,
                profiles,
                mock(TestResourceRepository.class),
                mock(AccessPolicyRepository.class),
                mock(AssessmentRepository.class),
                encryption,
                new SessionContextFactory(profiles, encryption, mapper),
                mapper);
    }

    private static CredentialEncryptionService encryptionService() {
        return new CredentialEncryptionService(
                Base64.getEncoder().encodeToString(new byte[32]));
    }
}
