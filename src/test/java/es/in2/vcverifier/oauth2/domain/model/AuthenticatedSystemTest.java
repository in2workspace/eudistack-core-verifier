package es.in2.vcverifier.oauth2.domain.model;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.Payload;
import es.in2.vcverifier.shared.crypto.JWTServiceImpl;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class AuthenticatedSystemTest {

    private static final String CLIENT_ID = "did:key:zDnaeMachine";
    private static final String TYPE = "learcredential.machine.w3c.3";
    private static final String MANDATOR = "\"mandator\":{\"organizationIdentifier\":\"VATES-B12345678\"}";
    private static final AuthenticatedSystem COMPLETE = new AuthenticatedSystem(
            CLIENT_ID, "pedidos.red-logistica.example", "VATES-B12345678", "urn:uuid:1", TYPE);

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void from_vcdm11Credential_readsTheDataOfTheVcObject() throws Exception {
        AuthenticatedSystem system = fromPayload("{\"iss\":\"did:elsi:VATES-1\",\"jti\":\"outer\",\"vc\":" + credential(
                "\"id\":\"urn:uuid:1\"", "\"domain\":\"pedidos.red-logistica.example\"", MANDATOR) + "}");

        assertEquals(COMPLETE, system);
    }

    @Test
    void from_vcdm20Credential_readsTheDataOfTheWholePayload() throws Exception {
        AuthenticatedSystem system = fromPayload(credential("\"iss\":\"did:elsi:VATES-1\",\"id\":\"urn:uuid:1\"",
                "\"domain\":\"pedidos.red-logistica.example\"", MANDATOR));

        assertEquals(COMPLETE, system);
    }

    @Test
    void from_domainAndServiceName_takesTheDomain() throws Exception {
        assertEquals("a.example", withMandatee("\"serviceName\":\"Pedidos\",\"domain\":\"a.example\"").name());
    }

    @Test
    void from_withoutDomain_takesTheServiceName() throws Exception {
        assertEquals("Pedidos", withMandatee("\"serviceName\":\"Pedidos\"").name());
    }

    @Test
    void from_withoutDomainNorServiceName_hasNoNameButKeepsTheClientId() throws Exception {
        AuthenticatedSystem system = withMandatee("\"ipAddress\":\"10.0.0.1\"");

        assertNull(system.name());
        assertEquals(CLIENT_ID, system.clientId());
    }

    @Test
    void from_serviceId_isNeverTheName() throws Exception {
        assertNull(withMandatee("\"serviceId\":\"service-1\"").name());
    }

    @ParameterizedTest
    @ValueSource(strings = {"\"\"", "\"  \"", "null", "7", "true", "{}", "[\"a.example\"]"})
    void from_domainThatIsBlankOrNotText_countsAsMissing(String domain) throws Exception {
        assertEquals("Pedidos", withMandatee("\"serviceName\":\"Pedidos\",\"domain\":" + domain).name());
        assertNull(withMandatee("\"domain\":" + domain).name());
    }

    @ParameterizedTest
    @ValueSource(strings = {"\"\"", "\"  \"", "null", "7", "{}"})
    void from_organizationThatIsBlankOrNotText_isOmitted(String organization) throws Exception {
        String mandator = "\"mandator\":{\"organizationIdentifier\":" + organization + "}";

        assertNull(system(credential("\"id\":\"urn:uuid:1\"", "\"domain\":\"a.example\"", mandator)).organization());
    }

    @ParameterizedTest
    @MethodSource("textsTheTraceCannotCarry")
    void from_domainTheTraceCannotCarry_countsAsMissing(String domain) throws Exception {
        assertEquals("Pedidos",
                withMandatee("\"serviceName\":\"Pedidos\",\"domain\":" + quoted(domain)).name());
        assertNull(withMandatee("\"domain\":" + quoted(domain)).name());
    }

    @ParameterizedTest
    @MethodSource("textsTheTraceCannotCarry")
    void from_anyOtherFieldTheTraceCannotCarry_isOmitted(String text) throws Exception {
        AuthenticatedSystem system = AuthenticatedSystem.from(CLIENT_ID, objectMapper.readTree(credential(
                "\"id\":" + quoted(text) + ",\"jti\":\"jti-1\"", "\"domain\":\"a.example\"",
                "\"mandator\":{\"organizationIdentifier\":" + quoted(text) + "}")), text);

        assertNull(system.organization());
        assertEquals("jti-1", system.attestationId());
        assertNull(system.attestationType());
    }

    @ParameterizedTest
    @MethodSource("ordinaryTexts")
    void from_ordinaryText_isKeptAsItIs(String domain) throws Exception {
        assertEquals(domain, withMandatee("\"domain\":" + quoted(domain)).name());
    }

    static Stream<String> textsTheTraceCannotCarry() {
        return Stream.of(
                "eyJhbGciOiJub25lIn0.payload.signature",
                "Bearer eyJhbGciOiJub25lIn0.payload.signature",
                "a\u0000.example",
                "a\n.example",
                "a\u200B.example",
                "a\u202E.example",
                "a\u2028.example",
                "a\uD800.example",
                "\u00A0",
                "\u2007\u202F",
                "\u0301",
                "...",
                "a\u034F.example",
                "\u115F",
                "\u1160",
                "a\u17B4.example",
                "a\u180B.example",
                "\u2800",
                "\u3164",
                "a\uFE0F.example",
                "\uFFA0",
                "\uD80D\uDC41",
                "\uD80D\uDC42\uD80D\uDC41",
                "a\uDB40\uDD00.example",
                "a" + "\u0301".repeat(5) + ".example",
                "a" + "\u0301".repeat(255),
                "a" + "\u0301\u0302".repeat(127) + "\u0301",
                "a".repeat(257));
    }

    static Stream<String> ordinaryTexts() {
        return Stream.of(
                "https://pedidos.example/",
                "Gestión de pedidos (Ñandú & Cía., S.L.) nº 7 €",
                "Δοκιμή",
                "Pedidos\u00A0S.L.",
                "Cafe\u0301",
                "Việt Nam",
                "á̂̃̄.example",
                "東京",
                "7",
                "eyJ.example.com",
                "a".repeat(256));
    }

    @Test
    void from_withoutMandator_hasNoOrganization() throws Exception {
        assertNull(system("{\"credentialSubject\":{\"mandate\":{\"mandatee\":{\"domain\":\"a.example\"}}}}")
                .organization());
    }

    @Test
    void from_idAndJti_takesTheId() throws Exception {
        assertEquals("urn:uuid:1", system("{\"id\":\"urn:uuid:1\",\"jti\":\"jti-1\"}").attestationId());
    }

    @ParameterizedTest
    @ValueSource(strings = {"{\"jti\":\"jti-1\"}", "{\"id\":\" \",\"jti\":\"jti-1\"}", "{\"id\":7,\"jti\":\"jti-1\"}"})
    void from_withoutAUsableId_takesTheJti(String credential) throws Exception {
        assertEquals("jti-1", system(credential).attestationId());
    }

    /** The jti of VCDM 1.1 stays out of the vc object, so it does not get here (EUD-397 P2). */
    @Test
    void from_vcdm11CredentialWithJtiAndNoId_hasNoAttestationId() throws Exception {
        AuthenticatedSystem system = fromPayload("{\"jti\":\"outer\",\"vc\":" + credential(
                "\"type\":[\"VerifiableCredential\"]", "\"domain\":\"a.example\"", MANDATOR) + "}");

        assertNull(system.attestationId());
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"id\":\"\",\"jti\":\"\"}", "{\"id\":7,\"jti\":[]}"})
    void from_withoutIdNorJti_hasNoAttestationId(String credential) throws Exception {
        assertNull(system(credential).attestationId());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "  "})
    void from_blankType_hasNoAttestationType(String type) throws Exception {
        assertNull(AuthenticatedSystem.from(CLIENT_ID, objectMapper.readTree("{}"), type).attestationType());
    }

    /** As it reaches the token endpoint: what {@code extractVCFromPayload} takes out of the attestation. */
    private AuthenticatedSystem fromPayload(String payload) throws Exception {
        Object extracted = new JWTServiceImpl(null, objectMapper).extractVCFromPayload(
                new Payload(payload));
        return AuthenticatedSystem.from(CLIENT_ID, objectMapper.convertValue(extracted, JsonNode.class), TYPE);
    }

    private AuthenticatedSystem withMandatee(String mandatee) throws Exception {
        return system(credential("\"id\":\"urn:uuid:1\"", mandatee, MANDATOR));
    }

    private AuthenticatedSystem system(String credential) throws Exception {
        return AuthenticatedSystem.from(CLIENT_ID, objectMapper.readTree(credential), TYPE);
    }

    private String quoted(String text) throws Exception {
        return objectMapper.writeValueAsString(text);
    }

    private static String credential(String head, String mandatee, String mandator) {
        return "{" + head + ",\"credentialSubject\":{\"mandate\":{\"mandatee\":{" + mandatee + "}," + mandator + "}}}";
    }
}
