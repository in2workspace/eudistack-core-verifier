package es.in2.vcverifier.integration;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.in2.vcverifier.oauth2.infrastructure.adapter.SseEmitterStore;
import es.in2.vcverifier.shared.config.CacheStore;
import es.in2.vcverifier.shared.crypto.CryptoComponent;
import es.in2.vcverifier.shared.crypto.SdJwtVerificationService;
import es.in2.vcverifier.shared.domain.model.sdjwt.SdJwtVerificationResult;
import es.in2.vcverifier.sso.infrastructure.web.SsoBrowserBindingCookie;
import es.in2.vcverifier.verifier.domain.model.ClientData;
import es.in2.vcverifier.verifier.domain.model.ExternalTrustedListYamlData;
import es.in2.vcverifier.verifier.domain.model.config.TenantDomeConfig;
import es.in2.vcverifier.verifier.domain.service.ClientRegistryProvider;
import es.in2.vcverifier.verifier.domain.service.TenantConfigPort;
import es.in2.vcverifier.verifier.domain.service.VpService;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.web.util.UriComponentsBuilder;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static es.in2.vcverifier.shared.domain.util.Constants.VP_NONCE;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Wallet login with the real dispatcher, schema profiles, processor and error handler (EUD-404). Only the
 * cryptographic verification is simulated. The DCQL profile asks for machine credentials on purpose: the Verifier
 * must reject them whatever the configuration asks for.
 *
 * <p>{@code login-schemas} holds copies of {@code dev-tools/schemas} of eudistack-platform-dev, plus a test-only
 * profile without {@code grant_eligibility}.
 */
@SpringBootTest(properties = {
        "spring.flyway.enabled=false",
        "verifier.backend.local-files.schemas-dir=src/test/resources/login-schemas",
        "verifier.dcql.profiles.learcredential.credentials[0].id=employee_sd_jwt",
        "verifier.dcql.profiles.learcredential.credentials[0].format=dc+sd-jwt",
        "verifier.dcql.profiles.learcredential.credentials[0].meta.vct-values[0]=learcredential.employee.sd.1",
        "verifier.dcql.profiles.learcredential.credentials[1].id=machine_sd_jwt",
        "verifier.dcql.profiles.learcredential.credentials[1].format=dc+sd-jwt",
        "verifier.dcql.profiles.learcredential.credentials[1].meta.vct-values[0]=learcredential.machine.sd.1",
        "verifier.dcql.profiles.doctorid.credentials[0].id=doctorid_sd_jwt",
        "verifier.dcql.profiles.doctorid.credentials[0].format=dc+sd-jwt",
        "verifier.dcql.profiles.doctorid.credentials[0].meta.vct-values[0]=urn:es.cgcom:doctorid:1"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
@ExtendWith(OutputCaptureExtension.class)
class WalletLoginEligibilityIT {

    private static final String HOST = "cgcom.example.com";
    private static final String TENANT = "cgcom";
    private static final String CLIENT_ID = "wallet-portal-cgcom";
    private static final String REDIRECT_URI = "https://cgcom.example.com/portal/callback";
    private static final String COMPLETION_PATH = "/api/login/complete";
    private static final String VERIFICATION_EVENT = "event=business.credential.verified";
    private static final String MACHINE_DOMAIN = "machine.example.com";
    private static final String EMPLOYEE_EMAIL = "ana@example.com";
    private static final String DOCTOR_NUMBER = "282812345";

    private static final String MACHINE_MANDATE = """
            {"mandatee": {"domain": "%s", "ipAddress": "10.0.0.1"},
             "mandator": {"organizationIdentifier": "VATES-B00000000"}, "power": []}""".formatted(MACHINE_DOMAIN);
    private static final String EMPLOYEE_MANDATE = """
            {"mandatee": {"email": "%s", "firstName": "Ana", "lastName": "Lopez"},
             "mandator": {"organizationIdentifier": "VATES-B00000000"}, "power": []}""".formatted(EMPLOYEE_EMAIL);

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private CryptoComponent cryptoComponent;
    @Autowired
    private CacheStore<OAuth2AuthorizationRequest> pendingLogins;

    @MockitoBean
    private TenantConfigPort tenantConfigPort;
    @MockitoBean
    private VpService vpService;
    @MockitoBean
    private SdJwtVerificationService sdJwtVerificationService;
    @MockitoSpyBean
    private SseEmitterStore sseEmitterStore;

    @TestConfiguration
    static class Clients {

        @Bean
        @Primary
        ClientRegistryProvider walletClientRegistryProvider() {
            return () -> new ExternalTrustedListYamlData(List.of(new ClientData(CLIENT_ID, REDIRECT_URI, CLIENT_ID,
                    null, List.of(REDIRECT_URI), List.of("openid", "learcredential", "doctorid"), List.of("none"),
                    List.of("authorization_code"), false, List.of(), true, null, null, TENANT, null, null, null,
                    List.of("wallet"))));
        }
    }

    @BeforeEach
    void acceptBothFormats() {
        when(tenantConfigPort.getDomeConfig(any())).thenReturn(new TenantDomeConfig(true, true));
    }

    // --- machine credentials are rejected ---

    @Test
    void machineSdJwt_isRejectedAsNotEligible(CapturedOutput output) throws Exception {
        Login login = openLogin("learcredential");

        MvcResult result = presentSdJwt(login, "learcredential.machine.sd.1",
                "\"mandate\": " + MACHINE_MANDATE);

        assertNotEligible(login, result, "learcredential.machine.sd.1", output);
    }

    @ParameterizedTest
    @ValueSource(strings = {"learcredential.machine.w3c.3", "learcredential.machine.w3c.2", "LEARCredentialMachine"})
    void machineJwtVc_isRejectedAsNotEligible(String type, CapturedOutput output) throws Exception {
        Login login = openLogin("learcredential");

        MvcResult result = presentJwtVc(login, type, MACHINE_MANDATE);

        assertNotEligible(login, result, type, output);
    }

    @Test
    void profileWithoutGrantEligibility_isRejectedAsNotEligible(CapturedOutput output) throws Exception {
        Login login = openLogin("learcredential");

        MvcResult result = presentJwtVc(login, "gx.labelcredential.w3c.1", "{}");

        assertNotEligible(login, result, "gx.labelcredential.w3c.1", output);
    }

    @Test
    void anotherPresentationAfterTheRejection_findsNoLogin() throws Exception {
        Login login = openLogin("learcredential");
        MvcResult first = presentJwtVc(login, "learcredential.machine.w3c.3", MACHINE_MANDATE);
        assertThat(first.getResponse().getStatus()).isEqualTo(403);

        MvcResult second = presentJwtVc(login, "learcredential.employee.w3c.4", EMPLOYEE_MANDATE);

        assertThat(second.getResponse().getStatus()).isEqualTo(404);
        verify(sseEmitterStore).sendValidationFailed(eq(login.state()), eq("INVALID_STATE"), anyString());
        verify(sseEmitterStore, never()).send(anyString(), anyString());
    }

    // --- person credentials log in as before ---

    @Test
    void employeeSdJwt_logsIn(CapturedOutput output) throws Exception {
        Login login = openLogin("learcredential");

        MvcResult result = presentSdJwt(login, "learcredential.employee.sd.1",
                "\"mandate\": " + EMPLOYEE_MANDATE);

        assertThat(exchangeTokens(login, result).path("email").asText()).isEqualTo(EMPLOYEE_EMAIL);
        assertThat(verificationLines(output)).singleElement().asString().contains("outcome=ok");
    }

    @ParameterizedTest
    @ValueSource(strings = {"learcredential.employee.w3c.4", "LEARCredentialEmployee"})
    void employeeJwtVc_logsIn(String type) throws Exception {
        Login login = openLogin("learcredential");

        MvcResult result = presentJwtVc(login, type, EMPLOYEE_MANDATE);

        assertThat(exchangeTokens(login, result).path("email").asText()).isEqualTo(EMPLOYEE_EMAIL);
    }

    @Test
    void doctorId_logsIn() throws Exception {
        Login login = openLogin("doctorid");

        MvcResult result = presentSdJwt(login, "urn:es.cgcom:doctorid:1", """
                "givenName": "Ana", "familyName": "Lopez", "personal_administrative_number": "%s",
                "medical_speciality": ["Medicina Familiar y Comunitaria"]""".formatted(DOCTOR_NUMBER));

        assertThat(exchangeTokens(login, result).path("given_name").asText()).isEqualTo("Ana");
    }

    // --- helpers ---

    private void assertNotEligible(Login login, MvcResult result, String type, CapturedOutput output) throws Exception {
        assertThat(result.getResponse().getStatus()).isEqualTo(403);
        assertThat(objectMapper.readTree(result.getResponse().getContentAsString()).path("type").asText())
                .isEqualTo("credential_not_eligible");
        verify(sseEmitterStore).sendValidationFailed(anyString(), anyString(), anyString());
        verify(sseEmitterStore).sendValidationFailed(eq(login.state()), eq("CREDENTIAL_NOT_ELIGIBLE"), anyString());
        verify(sseEmitterStore, never()).send(anyString(), anyString());
        assertThat(verificationLines(output)).singleElement().asString()
                .contains("configurationId=" + type + " ", "outcome=error", "reason=CREDENTIAL_NOT_ELIGIBLE")
                .doesNotContain(MACHINE_DOMAIN);
        assertThat(output.getAll()).doesNotContain("Authorization code generated");
    }

    private static List<String> verificationLines(CapturedOutput output) {
        return output.getAll().lines().filter(line -> line.contains(VERIFICATION_EVENT)).toList();
    }

    private Login openLogin(String credentialScope) throws Exception {
        String codeVerifier = UUID.randomUUID() + "-" + UUID.randomUUID();
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
        MockHttpServletResponse response = mockMvc.perform(get("/oidc/authorize")
                .with(host())
                .param("response_type", "code")
                .param("client_id", CLIENT_ID)
                .param("redirect_uri", REDIRECT_URI)
                .param("scope", "openid " + credentialScope)
                .param("state", "state-" + UUID.randomUUID())
                .param("nonce", "nonce-" + UUID.randomUUID())
                .param("code_challenge", Base64.getUrlEncoder().withoutPadding().encodeToString(digest))
                .param("code_challenge_method", "S256")).andReturn().getResponse();
        String location = response.getHeader(HttpHeaders.LOCATION);
        assertThat(location).as("authorization redirect").isNotNull();
        String state = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("state");
        assertThat(state).as("state in %s", location).isNotBlank();
        return new Login(state, codeVerifier, response.getCookie(SsoBrowserBindingCookie.COOKIE_NAME));
    }

    private MvcResult presentSdJwt(Login login, String vct, String claims) throws Exception {
        Map<String, Object> resolved = objectMapper.readValue(
                "{\"vct\": \"%s\", \"iss\": \"https://issuer.example.com\", %s}".formatted(vct, claims),
                new TypeReference<>() { });
        when(sdJwtVerificationService.verifyPresentation(anyString(), any(), any()))
                .thenReturn(new SdJwtVerificationResult(resolved, vct, null));
        return present(login, "{\"query\": [\"header.payload.signature~disclosure~\"]}");
    }

    private MvcResult presentJwtVc(Login login, String type, String mandate) throws Exception {
        when(vpService.extractCredentialFromVerifiablePresentationAsJsonNode(anyString())).thenReturn(
                objectMapper.readTree("""
                        {"type": ["VerifiableCredential", "%s"], "issuer": {"organizationIdentifier": "VATES-A00000000"},
                         "credentialSubject": {"mandate": %s}}""".formatted(type, mandate)));
        OAuth2AuthorizationRequest pending = pendingLogins.getIfPresent(login.state());
        Object nonce = pending == null ? "none" : pending.getAdditionalParameters().get(VP_NONCE);
        SignedJWT presentation = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), new JWTClaimsSet.Builder()
                .audience(cryptoComponent.getClientId())
                .claim("nonce", nonce)
                .expirationTime(Date.from(Instant.now().plusSeconds(60)))
                .build());
        presentation.sign(new MACSigner("0123456789abcdef0123456789abcdef"));
        return present(login, presentation.serialize());
    }

    private MvcResult present(Login login, String vpToken) throws Exception {
        return mockMvc.perform(post("/oid4vp/auth-response")
                .with(host())
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("state", login.state())
                .param("vp_token", Base64.getEncoder().encodeToString(vpToken.getBytes(StandardCharsets.UTF_8))))
                .andReturn();
    }

    /** Follows the redirect the browser gets over SSE up to the tokens, and returns the ID token claims. */
    private JsonNode exchangeTokens(Login login, MvcResult presentation) throws Exception {
        assertThat(presentation.getResponse().getStatus()).isEqualTo(200);
        verify(sseEmitterStore, never()).sendValidationFailed(anyString(), anyString(), anyString());
        ArgumentCaptor<String> redirect = ArgumentCaptor.forClass(String.class);
        verify(sseEmitterStore).send(eq(login.state()), redirect.capture());
        String location = redirect.getValue();
        if (location.contains(COMPLETION_PATH)) {
            location = mockMvc.perform(get(location.substring(location.indexOf(COMPLETION_PATH)))
                            .with(host()).cookie(login.binding()))
                    .andReturn().getResponse().getHeader(HttpHeaders.LOCATION);
        }
        assertThat(location).startsWith(REDIRECT_URI);
        String code = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");
        assertThat(code).isNotBlank();

        MockHttpServletResponse token = mockMvc.perform(post("/oidc/token")
                .with(host())
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("grant_type", "authorization_code")
                .param("code", code)
                .param("redirect_uri", REDIRECT_URI)
                .param("client_id", CLIENT_ID)
                .param("code_verifier", login.codeVerifier())).andReturn().getResponse();
        assertThat(token.getStatus()).as(token.getContentAsString()).isEqualTo(200);
        JsonNode tokens = objectMapper.readTree(token.getContentAsString());
        assertThat(tokens.path("access_token").asText()).isNotBlank();
        return objectMapper.readTree(Base64.getUrlDecoder().decode(tokens.path("id_token").asText().split("\\.")[1]));
    }

    private static RequestPostProcessor host() {
        return request -> {
            request.setScheme("https");
            request.setSecure(true);
            request.setServerPort(443);
            request.setServerName(HOST);
            return request;
        };
    }

    private record Login(String state, String codeVerifier, Cookie binding) {
    }
}
