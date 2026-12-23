package es.in2.vcverifier.verifier.infrastructure.adapter;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.Payload;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.SignedJWT;
import es.in2.vcverifier.shared.crypto.CertificateValidationService;
import es.in2.vcverifier.shared.crypto.JWTService;
import es.in2.vcverifier.shared.domain.exception.FailedCommunicationException;
import es.in2.vcverifier.shared.domain.exception.JWTClaimMissingException;
import es.in2.vcverifier.shared.domain.exception.JWTParsingException;
import es.in2.vcverifier.verifier.domain.exception.*;
import es.in2.vcverifier.verifier.domain.model.GenericCredential;
import es.in2.vcverifier.verifier.domain.model.issuer.IssuerCredentialsCapabilities;
import es.in2.vcverifier.verifier.domain.model.validation.RevocationPaths;
import es.in2.vcverifier.verifier.domain.model.validation.SchemaProfile;
import es.in2.vcverifier.verifier.domain.model.validation.ValidationPaths;
import es.in2.vcverifier.verifier.domain.model.validation.ValidationResult;
import es.in2.vcverifier.verifier.domain.service.CredentialStatusVerifier;
import es.in2.vcverifier.verifier.domain.service.CredentialValidator;
import es.in2.vcverifier.verifier.domain.service.TrustFrameworkService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import java.lang.reflect.Method;
import java.security.interfaces.ECPublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class VpServiceImplTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Mock
    private JWTService jwtService;
    @Mock
    private TrustFrameworkService trustFrameworkService;
    @Mock
    private CertificateValidationService certificateValidationService;
    @Mock
    private GenericCredentialFactory genericCredentialFactory;
    @Mock
    private CredentialValidator credentialValidator;
    @Mock
    private CryptographicBindingValidator cryptographicBindingValidator;
    @Mock
    private ObjectMapper objectMapper;
    @Mock
    private CredentialStatusVerifier bitstringStatusListVerifier;

    private VpServiceImpl vpServiceImpl;

    @BeforeEach
    void setUp() {
        vpServiceImpl = new VpServiceImpl(
                jwtService, objectMapper, trustFrameworkService,
                certificateValidationService, genericCredentialFactory,
                credentialValidator, cryptographicBindingValidator,
                List.of(bitstringStatusListVerifier)
        );
        lenient().when(credentialValidator.validate(any()))
                .thenReturn(ValidationResult.builder().valid(true).errors(List.of()).build());
    }

    // --- VP structure tests (before credential mapping) ---

    @Test
    void verifyVerifiablePresentation_vp_claim_with_verifiableCredential_claim_is_not_found_throws_CredentialException() {
        String vpClaimWithVcArrayEmpty = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJkaWQ6a2V5OnpEbmFlblF6WEthVE5SNlYyaWZyY0VFU042VFR1WWpweWFmUGh0c1pZU3Y0VlJia3IiLCJuYmYiOjE3MTc0MzgwMDMsImlzcyI6ImRpZDprZXk6ekRuYWVuUXpYS2FUTlI2VjJpZnJjRUVTTjZUVHVZanB5YWZQaHRzWllTdjRWUmJrciIsInZwIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy8yMDE4L2NyZWRlbnRpYWxzL3YxIl0sImhvbGRlciI6ImRpZDprZXk6ekRuYWVuUXpYS2FUTlI2VjJpZnJjRUVTTjZUVHVZanB5YWZQaHRzWllTdjRWUmJrciIsImlkIjoiNDFhY2FkYTMtNjdiNC00OTRlLWE2ZTMtZTA5NjY0NDlmMjVkIiwidHlwZSI6WyJWZXJpZmlhYmxlUHJlc2VudGF0aW9uIl0sInZlcmlmaWFibGVDcmVkZW50aWFsIjpbXX0sImV4cCI6MTcyMDAzMDAwMywiaWF0IjoxNzE3NDM4MDAzLCJqdGkiOiI0MWFjYWRhMy02N2I0LTQ5NGUtYTZlMy1lMDk2NjQ0OWYyNWQifQ.kR4ob7mBGb246EpUYpMRKaESEqGc7yZaNnyoZpkxbMrF_bgC9VLRmMagsHP4DXfl7f8XyBUKFyUcda2PUPs-bA";

        assertThrows(CredentialException.class, () ->
                vpServiceImpl.verifyVerifiablePresentation(vpClaimWithVcArrayEmpty)
        );
    }

    @Test
    void verifyVerifiablePresentation_vp_claim_with_verifiableCredential_claim_is_not_an_array_throws_CredentialException() {
        String vpClaimWithVcNotArrayFormat = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJkaWQ6a2V5OnpEbmFlblF6WEthVE5SNlYyaWZyY0VFU042VFR1WWpweWFmUGh0c1pZU3Y0VlJia3IiLCJuYmYiOjE3MTc0MzgwMDMsImlzcyI6ImRpZDprZXk6ekRuYWVuUXpYS2FUTlI2VjJpZnJjRUVTTjZUVHVZanB5YWZQaHRzWllTdjRWUmJrciIsInZwIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy8yMDE4L2NyZWRlbnRpYWxzL3YxIl0sImhvbGRlciI6ImRpZDprZXk6ekRuYWVuUXpYS2FUTlI2VjJpZnJjRUVTTjZUVHVZanB5YWZQaHRzWllTdjRWUmJrciIsImlkIjoiNDFhY2FkYTMtNjdiNC00OTRlLWE2ZTMtZTA5NjY0NDlmMjVkIiwidHlwZSI6WyJWZXJpZmlhYmxlUHJlc2VudGF0aW9uIl0sInZlcmlmaWFibGVDcmVkZW50aWFsIjoibm90LWFycmF5LWZvcm1hdCJ9LCJleHAiOjE3MjAwMzAwMDMsImlhdCI6MTcxNzQzODAwMywianRpIjoiNDFhY2FkYTMtNjdiNC00OTRlLWE2ZTMtZTA5NjY0NDlmMjVkIn0.0Jpm4g5IUBnZRH5Zf1FSs0nSJmdD9dQncchlFJoqT_tDU733rXLT7UbD0f4KIfwPPZn_APKNt-h5ziTQjgXJiw";

        assertThrows(CredentialException.class, () ->
                vpServiceImpl.verifyVerifiablePresentation(vpClaimWithVcNotArrayFormat)
        );
    }

    @Test
    void verifyVerifiablePresentation_vp_claim_without_verifiableCredential_claim_inside_throws_JWTClaimMissingException() {
        String vpClaimNotValidObject = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyLCJ2cCI6e319.hLaehswoW9QiU_FmLGCDZIPOvnNOvn2HsOCs9lKhHUE";

        assertThrows(JWTClaimMissingException.class, () ->
                vpServiceImpl.verifyVerifiablePresentation(vpClaimNotValidObject)
        );
    }

    @Test
    void verifyVerifiablePresentation_vp_claim_not_valid_object_throws_JWTClaimMissingException() {
        String vpClaimNotValidObject = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyLCJ2cCI6ImludmFsaWRWcEZvcm1hdCJ9.5-6R9OxqX7lXEEqVL_12Bf0UODXnkPtrt_ntoD2IrPQ";

        assertThrows(JWTClaimMissingException.class, () ->
                vpServiceImpl.verifyVerifiablePresentation(vpClaimNotValidObject)
        );
    }

    @Test
    void verifyVerifiablePresentation_invalidVP_throws_JWTClaimMissingException() {
        String jwtWithoutVpClaim = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

        assertThrows(JWTClaimMissingException.class, () ->
                vpServiceImpl.verifyVerifiablePresentation(jwtWithoutVpClaim)
        );
    }

    @Test
    void verifyVerifiablePresentation_invalidVP_throws_JWTParsingException() {
        String invalidVP = "invalidVPJWT";

        assertThrows(JWTParsingException.class, () ->
                vpServiceImpl.verifyVerifiablePresentation(invalidVP)
        );
    }

    // --- Credential mapping failure tests ---

    @Test
    void verifyVerifiablePresentation_factoryThrowsCredentialMappingException() {
        String verifiablePresentation = buildVpWithInnerVc();

        Payload payload = mock(Payload.class);
        when(jwtService.extractPayloadFromSignedJWT(any(SignedJWT.class))).thenReturn(payload);
        when(genericCredentialFactory.create(payload))
                .thenThrow(new CredentialMappingException("Invalid payload format for Verifiable Credential."));

        assertThrows(CredentialMappingException.class,
                () -> vpServiceImpl.verifyVerifiablePresentation(verifiablePresentation));
    }

    @Test
    void verifyVerifiablePresentation_factoryThrowsInvalidCredentialTypeException() throws Exception {
        String vpToken = "vp.jwt";
        String vcJwt = "vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mocked = mockStatic(SignedJWT.class)) {
            mocked.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mocked.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaims = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaims);
            when(vpClaims.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);
            when(genericCredentialFactory.create(payload))
                    .thenThrow(new InvalidCredentialTypeException("Unsupported credential type: [invalid]"));

            assertThrows(InvalidCredentialTypeException.class,
                    () -> vpServiceImpl.verifyVerifiablePresentation(vpToken));
        }
    }

    // --- Full pipeline success tests ---

    @Test
    void validateVerifiablePresentation_success_noRevocation_noMandator() throws Exception {
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);
        ECPublicKey vpSignerKey = mock(ECPublicKey.class);

        try (MockedStatic<SignedJWT> mockedSignedJWT = mockStatic(SignedJWT.class)) {
            mockedSignedJWT.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mockedSignedJWT.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaimsSet = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaimsSet);
            when(vpClaimsSet.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            GenericCredential credential = buildGenericCredential(
                    Instant.now().minus(1, ChronoUnit.MINUTES),
                    Instant.now().plus(5, ChronoUnit.MINUTES),
                    "VATES-FOO",
                    null,
                    null
            );
            when(genericCredentialFactory.create(payload)).thenReturn(credential);

            List<IssuerCredentialsCapabilities> caps = List.of(
                    IssuerCredentialsCapabilities.builder()
                            .credentialsType("LEARCredentialEmployee")
                            .validFor(null)
                            .claims(null)
                            .build()
            );
            when(trustFrameworkService.getTrustedIssuerListData("VATES-FOO")).thenReturn(caps);

            Map<String, Object> vcHeaderMap = new HashMap<>();
            vcHeaderMap.put("x5c", List.of("base64Cert"));

            JWSHeader vcHeader = mock(JWSHeader.class);
            when(vcSignedJWT.getHeader()).thenReturn(vcHeader);
            when(vcHeader.toJSONObject()).thenReturn(vcHeaderMap);
            when(vcSignedJWT.serialize()).thenReturn(vcJwt);

            doNothing().when(certificateValidationService)
                    .extractAndVerifyCertificate(vcJwt, vcHeaderMap, "VATES-FOO");

            when(cryptographicBindingValidator.validateVpSignature(vpToken, vpSignedJWT))
                    .thenReturn(vpSignerKey);

            assertDoesNotThrow(() -> vpServiceImpl.verifyVerifiablePresentation(vpToken));

            verify(cryptographicBindingValidator).validateVpSignature(vpToken, vpSignedJWT);
            verify(cryptographicBindingValidator).validateCryptographicBinding(vpSignerKey, vcSignedJWT);
        }
    }

    @Test
    void validateVerifiablePresentation_success_withMandator() throws Exception {
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mockedSignedJWT = mockStatic(SignedJWT.class)) {
            mockedSignedJWT.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mockedSignedJWT.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaimsSet = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaimsSet);
            when(vpClaimsSet.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            GenericCredential credential = buildGenericCredential(
                    Instant.now().minus(1, ChronoUnit.MINUTES),
                    Instant.now().plus(1, ChronoUnit.DAYS),
                    "issuer",
                    "credentialSubject.mandate.mandator.organizationIdentifier",
                    null);
            when(genericCredentialFactory.create(payload)).thenReturn(credential);

            List<IssuerCredentialsCapabilities> caps = List.of(
                    IssuerCredentialsCapabilities.builder()
                            .credentialsType("LEARCredentialEmployee")
                            .validFor(null).claims(null).build()
            );
            when(trustFrameworkService.getTrustedIssuerListData("issuer")).thenReturn(caps);

            Map<String, Object> vcHeaderMap = new HashMap<>();
            vcHeaderMap.put("x5c", List.of("base64Cert"));
            JWSHeader vcHeader = mock(JWSHeader.class);
            when(vcSignedJWT.getHeader()).thenReturn(vcHeader);
            when(vcHeader.toJSONObject()).thenReturn(vcHeaderMap);
            when(vcSignedJWT.serialize()).thenReturn(vcJwt);

            doNothing().when(certificateValidationService).extractAndVerifyCertificate(any(), eq(vcHeaderMap), eq("issuer"));
            when(cryptographicBindingValidator.validateVpSignature(any(), any())).thenReturn(null);

            assertDoesNotThrow(() -> vpServiceImpl.verifyVerifiablePresentation(vpToken));
            verify(cryptographicBindingValidator).validateVpSignature(any(), any());
            verify(cryptographicBindingValidator).validateCryptographicBinding(isNull(), any());
        }
    }

    @Test
    void verifyVerifiablePresentation_m2mFlow_skipsCnfBinding_callsSignatureButNotBinding() throws Exception {
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mockedSignedJWT = mockStatic(SignedJWT.class)) {
            mockedSignedJWT.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mockedSignedJWT.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaimsSet = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaimsSet);
            when(vpClaimsSet.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            GenericCredential credential = buildGenericCredential(
                    Instant.now().minus(1, ChronoUnit.MINUTES),
                    Instant.now().plus(5, ChronoUnit.MINUTES),
                    "VATES-FOO", null, null);
            when(genericCredentialFactory.create(payload)).thenReturn(credential);

            List<IssuerCredentialsCapabilities> caps = List.of(
                    IssuerCredentialsCapabilities.builder()
                            .credentialsType("LEARCredentialEmployee")
                            .validFor(null).claims(null).build()
            );
            when(trustFrameworkService.getTrustedIssuerListData("VATES-FOO")).thenReturn(caps);

            JWSHeader vcHeader = mock(JWSHeader.class);
            when(vcSignedJWT.getHeader()).thenReturn(vcHeader);
            when(vcHeader.toJSONObject()).thenReturn(Map.of("x5c", List.of("base64Cert")));
            when(vcSignedJWT.serialize()).thenReturn(vcJwt);
            doNothing().when(certificateValidationService).extractAndVerifyCertificate(any(), anyMap(), anyString());
            when(cryptographicBindingValidator.validateVpSignature(any(), any())).thenReturn(null);

            assertDoesNotThrow(() -> vpServiceImpl.verifyVerifiablePresentation(vpToken, false));

            verify(cryptographicBindingValidator).validateVpSignature(any(), any());
            verify(cryptographicBindingValidator, never()).validateCryptographicBinding(any(), any());
        }
    }

    // --- Time window tests ---

    @Test
    void verifyVerifiablePresentation_expiredCredential_throwsCredentialExpiredException() throws Exception {
        String vpToken = "invalid-time-window.vp.jwt";
        String vcJwt = "invalid-time-window.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mockedSignedJWT = mockStatic(SignedJWT.class)) {
            mockedSignedJWT.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mockedSignedJWT.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaimsSet = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaimsSet);
            when(vpClaimsSet.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            GenericCredential credential = buildGenericCredential(
                    Instant.now().minus(2, ChronoUnit.DAYS),
                    Instant.now().minus(1, ChronoUnit.DAYS),
                    null, null, null);
            when(genericCredentialFactory.create(payload)).thenReturn(credential);

            assertThrows(CredentialExpiredException.class,
                    () -> vpServiceImpl.verifyVerifiablePresentation(vpToken));
        }
    }

    @Test
    void verifyVerifiablePresentation_notYetValid_throwsCredentialNotActiveException() throws Exception {
        String vpToken = "invalid-time-window.vp.jwt";
        String vcJwt = "invalid-time-window.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mockedSignedJWT = mockStatic(SignedJWT.class)) {
            mockedSignedJWT.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mockedSignedJWT.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaimsSet = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaimsSet);
            when(vpClaimsSet.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            GenericCredential credential = buildGenericCredential(
                    Instant.now().plus(1, ChronoUnit.DAYS),
                    Instant.now().plus(2, ChronoUnit.DAYS),
                    null, null, null);
            when(genericCredentialFactory.create(payload)).thenReturn(credential);

            assertThrows(CredentialNotActiveException.class,
                    () -> vpServiceImpl.verifyVerifiablePresentation(vpToken));
        }
    }

    // --- Revocation tests ---

    // SEC-S2: Fail-closed — status list unreachable now throws instead of proceeding.
    @Test
    void verifyVerifiablePresentation_statusListUnreachable_throwsFailedCommunicationException() throws Exception {
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mocked = mockStatic(SignedJWT.class)) {
            mocked.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mocked.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaims = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaims);
            when(vpClaims.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            GenericCredential credential = buildGenericCredentialWithRevocation(
                    Instant.now().minus(1, ChronoUnit.MINUTES),
                    Instant.now().plus(5, ChronoUnit.MINUTES),
                    "VATES-FOO", null);
            when(genericCredentialFactory.create(payload)).thenReturn(credential);

            when(bitstringStatusListVerifier.supports("BitstringStatusListEntry")).thenReturn(true);
            when(bitstringStatusListVerifier.isRevoked(
                    "https://status-list.example.com/status/1", "42", "revocation", "VATES-FOO"))
                    .thenThrow(new FailedCommunicationException("Connection refused"));

            assertThrows(FailedCommunicationException.class,
                    () -> vpServiceImpl.verifyVerifiablePresentation(vpToken));
        }
    }

    @Test
    void verifyVerifiablePresentation_credentialConfirmedRevoked_throwsCredentialRevokedException() throws Exception {
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mocked = mockStatic(SignedJWT.class)) {
            mocked.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mocked.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaims = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaims);
            when(vpClaims.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            GenericCredential credential = buildGenericCredentialWithRevocation(
                    Instant.now().minus(1, ChronoUnit.MINUTES),
                    Instant.now().plus(5, ChronoUnit.MINUTES),
                    "VATES-FOO", null);
            when(genericCredentialFactory.create(payload)).thenReturn(credential);

            when(bitstringStatusListVerifier.supports("BitstringStatusListEntry")).thenReturn(true);
            when(bitstringStatusListVerifier.isRevoked(
                    "https://status-list.example.com/status/1", "42", "revocation", "VATES-FOO"))
                    .thenReturn(true);

            assertThrows(CredentialRevokedException.class,
                    () -> vpServiceImpl.verifyVerifiablePresentation(vpToken));
        }
    }

    // EUD-401: without credentialStatus.type no verifier is tried, so a list of another holder
    // cannot end up accepted by a verifier that does not check it (PlainListEntity).
    @Test
    void verifyVerifiablePresentation_statusWithoutType_isRejectedWithoutTryingAnyVerifier() throws Exception {
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);
        CredentialStatusVerifier plainListEntityVerifier = mock(CredentialStatusVerifier.class);
        VpServiceImpl service = new VpServiceImpl(
                jwtService, objectMapper, trustFrameworkService,
                certificateValidationService, genericCredentialFactory,
                credentialValidator, cryptographicBindingValidator,
                List.of(bitstringStatusListVerifier, plainListEntityVerifier)
        );

        try (MockedStatic<SignedJWT> mocked = mockStatic(SignedJWT.class)) {
            mocked.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mocked.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaims = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaims);
            when(vpClaims.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            GenericCredential credential = buildGenericCredentialWithRevocation(
                    Instant.now().minus(1, ChronoUnit.MINUTES),
                    Instant.now().plus(5, ChronoUnit.MINUTES),
                    "VATES-FOO", null, null);
            when(genericCredentialFactory.create(payload)).thenReturn(credential);

            assertThrows(CredentialException.class,
                    () -> service.verifyVerifiablePresentation(vpToken));
            verifyNoInteractions(bitstringStatusListVerifier, plainListEntityVerifier);
            verifyNoInteractions(trustFrameworkService);
        }
    }

    // EUD-401: with a status reference and no issuer there is no holder to bind the list to.
    @Test
    void verifyVerifiablePresentation_statusWithoutAttestationIssuer_throwsCredentialMappingException() throws Exception {
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mocked = mockStatic(SignedJWT.class)) {
            mocked.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mocked.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaims = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaims);
            when(vpClaims.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            GenericCredential credential = buildGenericCredentialWithRevocation(
                    Instant.now().minus(1, ChronoUnit.MINUTES),
                    Instant.now().plus(5, ChronoUnit.MINUTES),
                    null, null);
            when(genericCredentialFactory.create(payload)).thenReturn(credential);
            when(bitstringStatusListVerifier.supports("BitstringStatusListEntry")).thenReturn(true);

            assertThrows(CredentialMappingException.class,
                    () -> vpServiceImpl.verifyVerifiablePresentation(vpToken));
            verify(bitstringStatusListVerifier, never()).isRevoked(any(), any(), any(), any());
        }
    }

    // --- Cryptographic binding tests ---

    @Test
    void verifyVerifiablePresentation_cryptographicBindingMismatch_throwsInvalidScopeException() throws Exception {
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mocked = mockStatic(SignedJWT.class)) {
            mocked.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mocked.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            setupFullPipelineMocks(vpSignedJWT, vcSignedJWT, vcJwt);

            when(cryptographicBindingValidator.validateVpSignature(any(), any())).thenReturn(null);
            doThrow(new InvalidScopeException("Cryptographic binding mismatch"))
                    .when(cryptographicBindingValidator).validateCryptographicBinding(any(), any());

            assertThrows(InvalidScopeException.class,
                    () -> vpServiceImpl.verifyVerifiablePresentation(vpToken));
        }
    }

    @Test
    void verifyVerifiablePresentation_signatureVerificationFails_throwsRuntimeException() throws Exception {
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mocked = mockStatic(SignedJWT.class)) {
            mocked.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mocked.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            setupFullPipelineMocks(vpSignedJWT, vcSignedJWT, vcJwt);

            doThrow(new RuntimeException("Signature verification failed"))
                    .when(cryptographicBindingValidator).validateVpSignature(any(), any());

            RuntimeException ex = assertThrows(RuntimeException.class,
                    () -> vpServiceImpl.verifyVerifiablePresentation(vpToken));
            assertEquals("Signature verification failed", ex.getMessage());
        }
    }

    @Test
    void verifyVerifiablePresentation_holderDidCannotBeResolved_throwsInvalidScopeException() throws Exception {
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mocked = mockStatic(SignedJWT.class)) {
            mocked.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mocked.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            setupFullPipelineMocks(vpSignedJWT, vcSignedJWT, vcJwt);

            doThrow(new InvalidScopeException("Cannot extract holder identity from VP"))
                    .when(cryptographicBindingValidator).validateVpSignature(any(), any());

            assertThrows(InvalidScopeException.class,
                    () -> vpServiceImpl.verifyVerifiablePresentation(vpToken));
        }
    }

    @Test
    void verifyVerifiablePresentation_publicKeyRetrievalFails_throwsRuntimeException() throws Exception {
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mocked = mockStatic(SignedJWT.class)) {
            mocked.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mocked.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            setupFullPipelineMocks(vpSignedJWT, vcSignedJWT, vcJwt);

            doThrow(new RuntimeException("Public key not found"))
                    .when(cryptographicBindingValidator).validateVpSignature(any(), any());

            RuntimeException ex = assertThrows(RuntimeException.class,
                    () -> vpServiceImpl.verifyVerifiablePresentation(vpToken));
            assertEquals("Public key not found", ex.getMessage());
        }
    }

    // --- CryptographicBindingValidator reflection tests ---

    @Test
    void extractDidFromKidIssSub_validKidWithFragment_returnsDidWithoutFragment() throws Exception {
        CryptographicBindingValidator service = new CryptographicBindingValidator(null, null);
        Method method = CryptographicBindingValidator.class.getDeclaredMethod("extractDidFromKidIssSub", String.class, String.class, String.class);
        method.setAccessible(true);

        String result = (String) method.invoke(service, "did:example:12345#fragment", null, null);
        assertEquals("did:example:12345", result);
    }

    @Test
    void extractDidFromKidIssSub_validKidWithoutFragment_returnsKid() throws Exception {
        CryptographicBindingValidator service = new CryptographicBindingValidator(null, null);
        Method method = CryptographicBindingValidator.class.getDeclaredMethod("extractDidFromKidIssSub", String.class, String.class, String.class);
        method.setAccessible(true);

        String result = (String) method.invoke(service, "did:example:12345", null, null);
        assertEquals("did:example:12345", result);
    }

    @Test
    void extractDidFromKidIssSub_invalidKid_validIss_returnsIss() throws Exception {
        CryptographicBindingValidator service = new CryptographicBindingValidator(null, null);
        Method method = CryptographicBindingValidator.class.getDeclaredMethod("extractDidFromKidIssSub", String.class, String.class, String.class);
        method.setAccessible(true);

        String result = (String) method.invoke(service, "invalid-kid", "did:example:iss", null);
        assertEquals("did:example:iss", result);
    }

    @Test
    void extractDidFromKidIssSub_invalidKid_invalidIss_validSub_returnsSub() throws Exception {
        CryptographicBindingValidator service = new CryptographicBindingValidator(null, null);
        Method method = CryptographicBindingValidator.class.getDeclaredMethod("extractDidFromKidIssSub", String.class, String.class, String.class);
        method.setAccessible(true);

        String result = (String) method.invoke(service, "invalid-kid", "invalid-iss", "did:example:sub");
        assertEquals("did:example:sub", result);
    }

    @Test
    void extractDidFromKidIssSub_allInvalid_returnsNull() throws Exception {
        CryptographicBindingValidator service = new CryptographicBindingValidator(null, null);
        Method method = CryptographicBindingValidator.class.getDeclaredMethod("extractDidFromKidIssSub", String.class, String.class, String.class);
        method.setAccessible(true);

        String result = (String) method.invoke(service, "invalid-kid", "invalid-iss", "invalid-sub");
        assertNull(result);
    }

    @Test
    void verifyVerifiablePresentation_mandatorDefined_extractsOrgIdWithoutCallingTrustFrameworkForMandator() throws Exception {
        // Arrange
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mockedSignedJWT = mockStatic(SignedJWT.class)) {
            mockedSignedJWT.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mockedSignedJWT.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaimsSet = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaimsSet);
            when(vpClaimsSet.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            GenericCredential credential = buildGenericCredential(
                    Instant.now().minus(1, ChronoUnit.MINUTES),
                    Instant.now().plus(1, ChronoUnit.DAYS),
                    "VATES-ISSUER",
                    "credentialSubject.mandate.mandator.organizationIdentifier",
                    null);
            when(genericCredentialFactory.create(payload)).thenReturn(credential);

            List<IssuerCredentialsCapabilities> caps = List.of(
                    IssuerCredentialsCapabilities.builder()
                            .credentialsType("LEARCredentialEmployee")
                            .validFor(null).claims(null).build()
            );
            when(trustFrameworkService.getTrustedIssuerListData("VATES-ISSUER")).thenReturn(caps);

            JWSHeader vcHeader = mock(JWSHeader.class);
            when(vcSignedJWT.getHeader()).thenReturn(vcHeader);
            when(vcHeader.toJSONObject()).thenReturn(Map.of("x5c", List.of("base64Cert")));
            when(vcSignedJWT.serialize()).thenReturn(vcJwt);
            doNothing().when(certificateValidationService).extractAndVerifyCertificate(any(), anyMap(), anyString());
            when(cryptographicBindingValidator.validateVpSignature(any(), any())).thenReturn(null);

            // Act
            assertDoesNotThrow(() -> vpServiceImpl.verifyVerifiablePresentation(vpToken));

            // Assert
            verify(trustFrameworkService, times(1)).getTrustedIssuerListData("VATES-ISSUER");
            verify(trustFrameworkService, never()).getTrustedIssuerListData("VATIT-1234");
        }
    }

    @Test
    void verifyVerifiablePresentation_mandatorPathBlank_treatedAsNotDeclared_skipsStep8() throws Exception {
        // Arrange
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mockedSignedJWT = mockStatic(SignedJWT.class)) {
            mockedSignedJWT.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mockedSignedJWT.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaimsSet = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaimsSet);
            when(vpClaimsSet.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            GenericCredential credential = buildGenericCredential(
                    Instant.now().minus(1, ChronoUnit.MINUTES),
                    Instant.now().plus(1, ChronoUnit.DAYS),
                    "VATES-ISSUER",
                    "",   // <-- blank path
                    null);
            when(genericCredentialFactory.create(payload)).thenReturn(credential);

            List<IssuerCredentialsCapabilities> caps = List.of(
                    IssuerCredentialsCapabilities.builder()
                            .credentialsType("LEARCredentialEmployee")
                            .validFor(null).claims(null).build()
            );
            when(trustFrameworkService.getTrustedIssuerListData("VATES-ISSUER")).thenReturn(caps);

            JWSHeader vcHeader = mock(JWSHeader.class);
            when(vcSignedJWT.getHeader()).thenReturn(vcHeader);
            when(vcHeader.toJSONObject()).thenReturn(Map.of("x5c", List.of("base64Cert")));
            when(vcSignedJWT.serialize()).thenReturn(vcJwt);
            doNothing().when(certificateValidationService).extractAndVerifyCertificate(any(), anyMap(), anyString());
            when(cryptographicBindingValidator.validateVpSignature(any(), any())).thenReturn(null);

            // Act
            assertDoesNotThrow(() -> vpServiceImpl.verifyVerifiablePresentation(vpToken));

            // Assert
            verify(trustFrameworkService, times(1)).getTrustedIssuerListData("VATES-ISSUER");
            verifyNoMoreInteractions(trustFrameworkService);
        }
    }

    @Test
    void verifyVerifiablePresentation_mandatorPathWhitespace_treatedAsNotDeclared_skipsStep8() throws Exception {
        // Arrange
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mockedSignedJWT = mockStatic(SignedJWT.class)) {
            mockedSignedJWT.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mockedSignedJWT.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaimsSet = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaimsSet);
            when(vpClaimsSet.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            GenericCredential credential = buildGenericCredential(
                    Instant.now().minus(1, ChronoUnit.MINUTES),
                    Instant.now().plus(1, ChronoUnit.DAYS),
                    "VATES-ISSUER",
                    "   ",   // <-- whitespace-only path
                    null);
            when(genericCredentialFactory.create(payload)).thenReturn(credential);

            List<IssuerCredentialsCapabilities> caps = List.of(
                    IssuerCredentialsCapabilities.builder()
                            .credentialsType("LEARCredentialEmployee")
                            .validFor(null).claims(null).build()
            );
            when(trustFrameworkService.getTrustedIssuerListData("VATES-ISSUER")).thenReturn(caps);

            JWSHeader vcHeader = mock(JWSHeader.class);
            when(vcSignedJWT.getHeader()).thenReturn(vcHeader);
            when(vcHeader.toJSONObject()).thenReturn(Map.of("x5c", List.of("base64Cert")));
            when(vcSignedJWT.serialize()).thenReturn(vcJwt);
            doNothing().when(certificateValidationService).extractAndVerifyCertificate(any(), anyMap(), anyString());
            when(cryptographicBindingValidator.validateVpSignature(any(), any())).thenReturn(null);

            // Act
            assertDoesNotThrow(() -> vpServiceImpl.verifyVerifiablePresentation(vpToken));

            // Assert
            verify(trustFrameworkService, times(1)).getTrustedIssuerListData("VATES-ISSUER");
            verify(trustFrameworkService, times(1)).getTrustedIssuerListData(anyString());
        }
    }

    @Test
    void verifyVerifiablePresentation_mandatorPathNull_skipsMandatorStep_andCompletesSuccessfully() throws Exception {
        // Arrange
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mockedSignedJWT = mockStatic(SignedJWT.class)) {
            mockedSignedJWT.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mockedSignedJWT.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaimsSet = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaimsSet);
            when(vpClaimsSet.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            GenericCredential credential = buildGenericCredential(
                    Instant.now().minus(1, ChronoUnit.MINUTES),
                    Instant.now().plus(1, ChronoUnit.DAYS),
                    "VATES-ISSUER",
                    null,
                    null);
            when(genericCredentialFactory.create(payload)).thenReturn(credential);

            List<IssuerCredentialsCapabilities> caps = List.of(
                    IssuerCredentialsCapabilities.builder()
                            .credentialsType("LEARCredentialEmployee")
                            .validFor(null).claims(null).build()
            );
            when(trustFrameworkService.getTrustedIssuerListData("VATES-ISSUER")).thenReturn(caps);

            JWSHeader vcHeader = mock(JWSHeader.class);
            when(vcSignedJWT.getHeader()).thenReturn(vcHeader);
            when(vcHeader.toJSONObject()).thenReturn(Map.of("x5c", List.of("base64Cert")));
            when(vcSignedJWT.serialize()).thenReturn(vcJwt);
            doNothing().when(certificateValidationService).extractAndVerifyCertificate(any(), anyMap(), anyString());
            when(cryptographicBindingValidator.validateVpSignature(any(), any())).thenReturn(null);

            // Act
            assertDoesNotThrow(() -> vpServiceImpl.verifyVerifiablePresentation(vpToken));

            // Assert
            verify(trustFrameworkService, times(1)).getTrustedIssuerListData("VATES-ISSUER");
            verify(trustFrameworkService, times(1)).getTrustedIssuerListData(anyString());
        }
    }

    @Test
    void verifyVerifiablePresentation_mandatorFieldMissing_throwsCredentialMappingException() throws Exception {
        // Arrange
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);

        try (MockedStatic<SignedJWT> mockedSignedJWT = mockStatic(SignedJWT.class)) {
            mockedSignedJWT.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mockedSignedJWT.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaimsSet = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaimsSet);
            when(vpClaimsSet.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            SchemaProfile profile = new SchemaProfile(
                    "LEARCredentialEmployee",
                    "learcredential.employee",
                    null,
                    new ValidationPaths("validFrom", "validUntil", null),
                    null,
                    false,
                    "issuer.organizationIdentifier",
                    "credentialSubject.mandate.mandator.nonExistentField"
            );

            com.fasterxml.jackson.databind.node.ObjectNode root = MAPPER.createObjectNode();
            root.putArray("type").add("VerifiableCredential").add("LEARCredentialEmployee");
            root.put("validFrom", Instant.now().minus(1, ChronoUnit.MINUTES).toString());
            root.put("validUntil", Instant.now().plus(1, ChronoUnit.DAYS).toString());
            com.fasterxml.jackson.databind.node.ObjectNode issuerNode = MAPPER.createObjectNode();
            issuerNode.put("organizationIdentifier", "VATES-ISSUER");
            root.set("issuer", issuerNode);
            com.fasterxml.jackson.databind.node.ObjectNode credentialSubject = MAPPER.createObjectNode();
            root.set("credentialSubject", credentialSubject);

            GenericCredential credential = new GenericCredential(
                    root, profile, "LEARCredentialEmployee",
                    List.of("VerifiableCredential", "LEARCredentialEmployee"),
                    List.of("https://www.w3.org/ns/credentials/v2")
            );
            when(genericCredentialFactory.create(payload)).thenReturn(credential);

            List<IssuerCredentialsCapabilities> caps = List.of(
                    IssuerCredentialsCapabilities.builder()
                            .credentialsType("LEARCredentialEmployee")
                            .validFor(null).claims(null).build()
            );
            when(trustFrameworkService.getTrustedIssuerListData("VATES-ISSUER")).thenReturn(caps);

            JWSHeader vcHeader = mock(JWSHeader.class);
            when(vcSignedJWT.getHeader()).thenReturn(vcHeader);
            when(vcHeader.toJSONObject()).thenReturn(Map.of("x5c", List.of("base64Cert")));
            when(vcSignedJWT.serialize()).thenReturn(vcJwt);
            doNothing().when(certificateValidationService).extractAndVerifyCertificate(any(), anyMap(), anyString());

            // Act & Assert
            CredentialMappingException ex = assertThrows(CredentialMappingException.class,
                    () -> vpServiceImpl.verifyVerifiablePresentation(vpToken));
            assertTrue(ex.getMessage().contains("Missing mandator org ID at path:"));
            assertTrue(ex.getMessage().contains("nonExistentField"));
        }
    }

    @Test
    void verifyVerifiablePresentation_issuerStepsIntact_trustFrameworkCalledOnlyForIssuer() throws Exception {
        // Arrange
        String vpToken = "valid.vp.jwt";
        String vcJwt = "valid.vc.jwt";

        SignedJWT vpSignedJWT = mock(SignedJWT.class);
        SignedJWT vcSignedJWT = mock(SignedJWT.class);
        ECPublicKey vpSignerKey = mock(ECPublicKey.class);

        try (MockedStatic<SignedJWT> mockedSignedJWT = mockStatic(SignedJWT.class)) {
            mockedSignedJWT.when(() -> SignedJWT.parse(vpToken)).thenReturn(vpSignedJWT);
            mockedSignedJWT.when(() -> SignedJWT.parse(vcJwt)).thenReturn(vcSignedJWT);

            JWTClaimsSet vpClaimsSet = mock(JWTClaimsSet.class);
            when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaimsSet);
            when(vpClaimsSet.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

            Payload payload = mock(Payload.class);
            when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

            GenericCredential credential = buildGenericCredential(
                    Instant.now().minus(1, ChronoUnit.MINUTES),
                    Instant.now().plus(1, ChronoUnit.DAYS),
                    "VATES-REAL-ISSUER",
                    "credentialSubject.mandate.mandator.organizationIdentifier",
                    null);
            when(genericCredentialFactory.create(payload)).thenReturn(credential);

            List<IssuerCredentialsCapabilities> caps = List.of(
                    IssuerCredentialsCapabilities.builder()
                            .credentialsType("LEARCredentialEmployee")
                            .validFor(null).claims(null).build()
            );
            when(trustFrameworkService.getTrustedIssuerListData("VATES-REAL-ISSUER")).thenReturn(caps);

            Map<String, Object> vcHeaderMap = new HashMap<>();
            vcHeaderMap.put("x5c", List.of("base64Cert"));
            JWSHeader vcHeader = mock(JWSHeader.class);
            when(vcSignedJWT.getHeader()).thenReturn(vcHeader);
            when(vcHeader.toJSONObject()).thenReturn(vcHeaderMap);
            when(vcSignedJWT.serialize()).thenReturn(vcJwt);

            doNothing().when(certificateValidationService)
                    .extractAndVerifyCertificate(eq(vcJwt), eq(vcHeaderMap), eq("VATES-REAL-ISSUER"));
            when(cryptographicBindingValidator.validateVpSignature(vpToken, vpSignedJWT)).thenReturn(vpSignerKey);

            // Act
            assertDoesNotThrow(() -> vpServiceImpl.verifyVerifiablePresentation(vpToken));

            // Assert
            verify(trustFrameworkService).getTrustedIssuerListData("VATES-REAL-ISSUER");
            verify(certificateValidationService).extractAndVerifyCertificate(vcJwt, vcHeaderMap, "VATES-REAL-ISSUER");
            verify(trustFrameworkService, never()).getTrustedIssuerListData("VATIT-1234");
            verify(cryptographicBindingValidator).validateVpSignature(vpToken, vpSignedJWT);
            verify(cryptographicBindingValidator).validateCryptographicBinding(vpSignerKey, vcSignedJWT);
        }
    }

    // --- Helper methods ---

    /**
     * Sets up all mocks for a full VP pipeline that passes all steps up to (but not including) step 9.
     * Uses a GenericCredential with mandator path configured.
     */
    private void setupFullPipelineMocks(SignedJWT vpSignedJWT, SignedJWT vcSignedJWT, String vcJwt) throws Exception {
        JWTClaimsSet vpClaims = mock(JWTClaimsSet.class);
        when(vpSignedJWT.getJWTClaimsSet()).thenReturn(vpClaims);
        when(vpClaims.getClaim("vp")).thenReturn(Map.of("verifiableCredential", List.of(vcJwt)));

        Payload payload = mock(Payload.class);
        when(jwtService.extractPayloadFromSignedJWT(vcSignedJWT)).thenReturn(payload);

        GenericCredential credential = buildGenericCredential(
                Instant.now().minus(1, ChronoUnit.MINUTES),
                Instant.now().plus(5, ChronoUnit.MINUTES),
                "VATES-FOO",
                "credentialSubject.mandate.mandator.organizationIdentifier",
                null);
        when(genericCredentialFactory.create(payload)).thenReturn(credential);

        List<IssuerCredentialsCapabilities> caps = List.of(
                IssuerCredentialsCapabilities.builder()
                        .credentialsType("LEARCredentialEmployee")
                        .validFor(null).claims(null).build()
        );
        when(trustFrameworkService.getTrustedIssuerListData("VATES-FOO")).thenReturn(caps);

        JWSHeader header = mock(JWSHeader.class);
        when(vcSignedJWT.getHeader()).thenReturn(header);
        when(header.toJSONObject()).thenReturn(Map.of("x5c", List.of("base64Cert")));
        when(vcSignedJWT.serialize()).thenReturn(vcJwt);
        doNothing().when(certificateValidationService).extractAndVerifyCertificate(any(), anyMap(), anyString());
    }

    /**
     * Builds a GenericCredential with no revocation configuration.
     */
    private GenericCredential buildGenericCredential(
            Instant validFrom, Instant validUntil,
            String issuerOrgId, String mandatorOrgIdPath,
            RevocationPaths revocationPaths) {

        ObjectNode root = MAPPER.createObjectNode();
        root.putArray("type").add("VerifiableCredential").add("LEARCredentialEmployee");
        root.putArray("@context")
                .add("https://www.w3.org/ns/credentials/v2")
                .add("https://trust-framework.dome-marketplace.eu/credentials/learcredentialemployee/v1");
        root.put("id", "urn:uuid:1234");
        root.put("validFrom", validFrom.toString());
        root.put("validUntil", validUntil.toString());

        // Issuer
        ObjectNode issuerNode = MAPPER.createObjectNode();
        issuerNode.put("organizationIdentifier", issuerOrgId != null ? issuerOrgId : "");
        root.set("issuer", issuerNode);

        // Mandator
        ObjectNode mandator = MAPPER.createObjectNode();
        mandator.put("organizationIdentifier", "VATIT-1234");
        ObjectNode mandate = MAPPER.createObjectNode();
        mandate.set("mandator", mandator);
        ObjectNode credentialSubject = MAPPER.createObjectNode();
        credentialSubject.set("mandate", mandate);
        root.set("credentialSubject", credentialSubject);

        ValidationPaths validationPaths = new ValidationPaths("validFrom", "validUntil", revocationPaths);

        SchemaProfile profile = new SchemaProfile(
                "LEARCredentialEmployee",
                "learcredential.employee",
                null,
                validationPaths,
                null,
                false,
                "issuer.organizationIdentifier",
                mandatorOrgIdPath
        );

        return new GenericCredential(
                root, profile, "LEARCredentialEmployee",
                List.of("VerifiableCredential", "LEARCredentialEmployee"),
                List.of("https://www.w3.org/ns/credentials/v2")
        );
    }

    /**
     * Builds a GenericCredential with revocation status configured.
     */
    private GenericCredential buildGenericCredentialWithRevocation(
            Instant validFrom, Instant validUntil,
            String issuerOrgId, String mandatorOrgIdPath) {
        return buildGenericCredentialWithRevocation(
                validFrom, validUntil, issuerOrgId, mandatorOrgIdPath, "BitstringStatusListEntry");
    }

    /**
     * Builds a GenericCredential with revocation status configured. A null {@code issuerOrgId}
     * leaves the credential without issuer; a null {@code statusType} leaves its status without type.
     */
    private GenericCredential buildGenericCredentialWithRevocation(
            Instant validFrom, Instant validUntil,
            String issuerOrgId, String mandatorOrgIdPath, String statusType) {

        RevocationPaths revocationPaths = new RevocationPaths(
                "credentialStatus.id",
                "credentialStatus.type",
                "credentialStatus.statusPurpose",
                "credentialStatus.statusListCredential",
                "credentialStatus.statusListIndex"
        );

        ObjectNode root = MAPPER.createObjectNode();
        root.putArray("type").add("VerifiableCredential").add("LEARCredentialEmployee");
        root.putArray("@context")
                .add("https://www.w3.org/ns/credentials/v2");
        root.put("id", "urn:uuid:cred-1");
        root.put("validFrom", validFrom.toString());
        root.put("validUntil", validUntil.toString());

        if (issuerOrgId != null) {
            ObjectNode issuerNode = MAPPER.createObjectNode();
            issuerNode.put("organizationIdentifier", issuerOrgId);
            root.set("issuer", issuerNode);
        }

        ObjectNode mandator = MAPPER.createObjectNode();
        mandator.put("organizationIdentifier", "VATIT-1234");
        ObjectNode mandate = MAPPER.createObjectNode();
        mandate.set("mandator", mandator);
        ObjectNode credentialSubject = MAPPER.createObjectNode();
        credentialSubject.set("mandate", mandate);
        root.set("credentialSubject", credentialSubject);

        ObjectNode statusNode = MAPPER.createObjectNode();
        statusNode.put("id", "urn:uuid:status-1");
        if (statusType != null) {
            statusNode.put("type", statusType);
        }
        statusNode.put("statusPurpose", "revocation");
        statusNode.put("statusListCredential", "https://status-list.example.com/status/1");
        statusNode.put("statusListIndex", "42");
        root.set("credentialStatus", statusNode);

        ValidationPaths validationPaths = new ValidationPaths("validFrom", "validUntil", revocationPaths);

        SchemaProfile profile = new SchemaProfile(
                "LEARCredentialEmployee",
                "learcredential.employee",
                null,
                validationPaths,
                null,
                false,
                "issuer.organizationIdentifier",
                mandatorOrgIdPath
        );

        return new GenericCredential(
                root, profile, "LEARCredentialEmployee",
                List.of("VerifiableCredential", "LEARCredentialEmployee"),
                List.of("https://www.w3.org/ns/credentials/v2")
        );
    }

    @Test
    void extractHolderKey_returnsTheKeyBoundToTheFirstCredential() throws Exception {
        ECKey holderKey = new ECKeyGenerator(Curve.P_256).generate();
        when(cryptographicBindingValidator.resolveHolderKey(any(SignedJWT.class))).thenReturn(holderKey.toPublicJWK());

        assertEquals(holderKey.toECPublicKey(), vpServiceImpl.extractHolderKey(buildVpWithInnerVc()));
    }

    @Test
    void extractHolderKey_credentialWithoutHolderKey_propagatesInvalidScopeException() {
        when(cryptographicBindingValidator.resolveHolderKey(any(SignedJWT.class)))
                .thenThrow(new InvalidScopeException("Credential missing cnf.jwk / cnf.kid / mandatee.id"));

        String vp = buildVpWithInnerVc();
        assertThrows(InvalidScopeException.class, () -> vpServiceImpl.extractHolderKey(vp));
    }

    /**
     * Builds a VP JWT string containing a nested VC JWT that triggers payload extraction.
     * Uses a pre-built base64 VP token with an embedded dummy VC.
     */
    private String buildVpWithInnerVc() {
        return "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJkaWQ6a2V5OnpEbmFlblF6WEthVE5SNlYyaWZyY0VFU042VFR1WWpweWFmUGh0c1pZU3Y0VlJia3IiLCJuYmYiOjE3MTc0MzgwMDMsImlzcyI6ImRpZDprZXk6ekRuYWVuUXpYS2FUTlI2VjJpZnJjRUVTTjZUVHVZanB5YWZQaHRzWllTdjRWUmJrciIsInZwIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy8yMDE4L2NyZWRlbnRpYWxzL3YxIl0sImhvbGRlciI6ImRpZDprZXk6ekRuYWVuUXpYS2FUTlI2VjJpZnJjRUVTTjZUVHVZanB5YWZQaHRzWllTdjRWUmJrciIsImlkIjoiNDFhY2FkYTMtNjdiNC00OTRlLWE2ZTMtZTA5NjY0NDlmMjVkIiwidHlwZSI6WyJWZXJpZmlhYmxlUHJlc2VudGF0aW9uIl0sInZlcmlmaWFibGVDcmVkZW50aWFsIjpbImV5SmhiR2NpT2lKSVV6STFOaUlzSW5SNWNDSTZJa3BYVkNKOS5leUp6ZFdJaU9pSXhNak0wTlRZM09Ea3dJaXdpYm1GdFpTSTZJa3B2YUc0Z1JHOWxJaXdpYVdGMElqb3hOVEUyTWpNNU1ESXlmUS5TZmxLeHdSSlNNZUtLRjJRVDRmd3BNZUpmMzZQT2s2eUpWX2FkUXNzdzVjIl19LCJleHAiOjE3MjAwMzAwMDMsImlhdCI6MTcxNzQzODAwMywianRpIjoiNDFhY2FkYTMtNjdiNC00OTRlLWE2ZTMtZTA5NjY0NDlmMjVkIn0._tIB_9fsQjZmJV2cgGDWtYXmps9fbLbMDtu8wZhIwC9u6I7RAaR4NK5WrnRC1TIVbQa06ZeneELxc_ktTkdhfA";
    }
}
