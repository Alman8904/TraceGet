package com.traceget.authentication;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.traceget.common.AuthenticationMethod;
import com.traceget.common.IdentityRole;
import com.traceget.entity.AuthenticationProfileEntity;
import com.traceget.entity.TargetApplicationEntity;
import com.traceget.entity.TestIdentityEntity;
import com.traceget.repository.AuthenticationProfileRepository;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.net.HttpCookie;
import java.net.URI;
import java.net.http.HttpRequest;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SessionIsolationTest {
    private static final String TARGET = "https://delivery.example.test";

    @Test
    void identitiesHaveIndependentCookieStoresAndAuthenticationHeaders() throws Exception {
        UUID cookieIdentityId = UUID.randomUUID();
        UUID bearerIdentityId = UUID.randomUUID();
        AuthenticationProfileRepository profiles =
                mock(AuthenticationProfileRepository.class);
        CredentialEncryptionService encryption = encryptionService();
        ObjectMapper mapper = new ObjectMapper();
        when(profiles.findById(cookieIdentityId)).thenReturn(Optional.of(
                profile(cookieIdentityId, AuthenticationMethod.SESSION_COOKIE,
                        null, Map.of("cookie", "sid=cookie-secret"), encryption, mapper)));
        when(profiles.findById(bearerIdentityId)).thenReturn(Optional.of(
                profile(bearerIdentityId, AuthenticationMethod.BEARER_TOKEN,
                        null, Map.of("token", "bearer-secret"), encryption, mapper)));

        SessionContextFactory factory =
                new SessionContextFactory(profiles, encryption, mapper);
        SessionContext cookieSession = factory.create(identity(cookieIdentityId));
        SessionContext bearerSession = factory.create(identity(bearerIdentityId));

        assertNotSame(cookieSession.cookieManager(), bearerSession.cookieManager());
        cookieSession.cookieManager().getCookieStore().add(
                URI.create(TARGET), new HttpCookie("server-session", "one"));
        assertTrue(bearerSession.cookieManager().getCookieStore()
                .get(URI.create(TARGET)).isEmpty());

        HttpRequest.Builder cookieRequest =
                HttpRequest.newBuilder(URI.create(TARGET + "/file")).GET();
        factory.applyCredentials(
                cookieIdentityId, cookieSession,
                URI.create(TARGET + "/file"), cookieRequest);
        HttpRequest.Builder bearerRequest =
                HttpRequest.newBuilder(URI.create(TARGET + "/file")).GET();
        factory.applyCredentials(
                bearerIdentityId, bearerSession,
                URI.create(TARGET + "/file"), bearerRequest);

        assertEquals("sid=cookie-secret",
                cookieRequest.build().headers().firstValue("Cookie").orElseThrow());
        assertTrue(cookieRequest.build().headers()
                .firstValue("Authorization").isEmpty());
        assertEquals("Bearer bearer-secret",
                bearerRequest.build().headers().firstValue("Authorization").orElseThrow());
        assertTrue(bearerRequest.build().headers().firstValue("Cookie").isEmpty());

        assertThrows(SecurityException.class, () -> factory.applyCredentials(
                cookieIdentityId, bearerSession,
                URI.create(TARGET + "/file"),
                HttpRequest.newBuilder(URI.create(TARGET + "/file"))));
    }

    @Test
    void credentialsCannotBeAppliedToAnUnrelatedOrigin() {
        UUID identityId = UUID.randomUUID();
        AuthenticationProfileRepository profiles =
                mock(AuthenticationProfileRepository.class);
        CredentialEncryptionService encryption = encryptionService();
        ObjectMapper mapper = new ObjectMapper();
        when(profiles.findById(identityId)).thenReturn(Optional.of(
                profile(identityId, AuthenticationMethod.BEARER_TOKEN, null,
                        Map.of("token", "private-token"), encryption, mapper)));
        SessionContextFactory factory =
                new SessionContextFactory(profiles, encryption, mapper);
        SessionContext session = factory.create(identity(identityId));

        assertThrows(SecurityException.class, () -> factory.applyCredentials(
                identityId, session,
                URI.create("https://other.example.test/file"),
                HttpRequest.newBuilder(URI.create("https://other.example.test/file"))));
    }

    private static TestIdentityEntity identity(UUID id) {
        TestIdentityEntity identity = new TestIdentityEntity(
                new TargetApplicationEntity("test", TARGET), "user", IdentityRole.STUDENT);
        ReflectionTestUtils.setField(identity, "id", id);
        return identity;
    }

    private static AuthenticationProfileEntity profile(
            UUID id, AuthenticationMethod method, String headerName,
            Map<String, String> credentials, CredentialEncryptionService encryption,
            ObjectMapper mapper) throws Exception {
        return new AuthenticationProfileEntity(
                id, method, headerName,
                encryption.encrypt(mapper.writeValueAsBytes(credentials)));
    }

    private static CredentialEncryptionService encryptionService() {
        return new CredentialEncryptionService(
                Base64.getEncoder().encodeToString(new byte[32]));
    }
}
