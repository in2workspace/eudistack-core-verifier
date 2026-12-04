package es.in2.vcverifier.shared.crypto;
import es.in2.vcverifier.shared.crypto.SdJwtVerificationServiceImpl;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.in2.vcverifier.shared.domain.exception.JWTVerificationException;
import es.in2.vcverifier.shared.domain.model.sdjwt.Disclosure;
import es.in2.vcverifier.shared.domain.model.sdjwt.SdJwt;
import es.in2.vcverifier.shared.domain.model.sdjwt.SdJwtVerificationResult;
import es.in2.vcverifier.shared.crypto.DIDService;
import es.in2.vcverifier.verifier.domain.exception.IssuerNotAuthorizedException;
import es.in2.vcverifier.verifier.domain.exception.TrustListUnavailableException;
import es.in2.vcverifier.verifier.domain.model.IssuerTrust;
import es.in2.vcverifier.verifier.domain.port.IssuerTrustValidationPort;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class SdJwtVerificationServiceImplTest {

    @Mock
    private DIDService didService;
    @Mock
    private IssuerTrustValidationPort issuerTrustValidationPort;

    private static final String ISSUER_ORG_ID = "VATES-A78446333";
    private static final IssuerTrust.Trusted TRUSTED = new IssuerTrust.Trusted(
            ISSUER_ORG_ID, "Issuer", "http://uri.eudistack.net/19602/SvcType/EAA/learcredential.employee.sd.1/Issuance",
            "https://lists.example/eaa-providers.jws", "http://uri.eudistack.net/19602/LoTEType/EAAProvidersList", 1);

    private SdJwtVerificationServiceImpl service;

    private ECKey issuerKey;
    private ECKey holderKey;

    @BeforeEach
    void setUp() throws Exception {
        service = new SdJwtVerificationServiceImpl(didService, issuerTrustValidationPort);
        issuerKey = new ECKeyGenerator(Curve.P_256).generate();
        holderKey = new ECKeyGenerator(Curve.P_256).generate();
    }

    @Test
    @DisplayName("Valid SD-JWT with disclosures and KB-JWT verifies successfully")
    void verifyPresentation_validSdJwt_succeeds() throws Exception {
        String issuerDid = "did:key:zIssuer123";
        String expectedAud = "https://verifier.example.com";
        String expectedNonce = "test-nonce-123";

        // Create disclosure
        String disclosureEncoded = createDisclosure("salt1", "given_name", "Alice");
        String digest = computeDigest(disclosureEncoded);

        // Build issuer JWT with _sd and cnf
        Map<String, Object> cnf = Map.of("jwk", holderKey.toPublicJWK().toJSONObject());
        JWTClaimsSet issuerClaims = new JWTClaimsSet.Builder()
                .issuer(issuerDid)
                .claim("vct", "LEARCredentialEmployee")
                .claim("_sd", List.of(digest))
                .claim("_sd_alg", "SHA-256")
                .claim("cnf", cnf)
                .claim("credentialSubject", Map.of("mandate", Map.of("mandator", Map.of("organizationIdentifier", "VATES-12345"))))
                .issueTime(Date.from(Instant.now().minus(1, ChronoUnit.HOURS)))
                .expirationTime(Date.from(Instant.now().plus(1, ChronoUnit.DAYS)))
                .build();

        String issuerJwtString = signJwt(issuerClaims, issuerKey);

        // Build KB-JWT
        String sdHashInput = issuerJwtString + "~" + disclosureEncoded + "~";
        String sdHash = computeSha256(sdHashInput);

        JWTClaimsSet kbClaims = new JWTClaimsSet.Builder()
                .audience(expectedAud)
                .claim("nonce", expectedNonce)
                .claim("sd_hash", sdHash)
                .issueTime(new Date())
                .build();
        String kbJwtString = signJwt(kbClaims, holderKey);

        String compact = issuerJwtString + "~" + disclosureEncoded + "~" + kbJwtString;

        when(didService.resolvePublicKeyFromDid(issuerDid)).thenReturn(issuerKey.toECPublicKey());
        when(issuerTrustValidationPort.validate(any(), any(), eq(issuerDid))).thenReturn(TRUSTED);

        SdJwtVerificationResult result = service.verifyPresentation(compact, expectedAud, expectedNonce);

        assertNotNull(result);
        assertEquals("LEARCredentialEmployee", result.vct());
        assertEquals("Alice", result.resolvedClaims().get("given_name"));
        assertNotNull(result.holderKey());
        assertNull(result.resolvedClaims().get("_sd"));
        assertNull(result.resolvedClaims().get("cnf"));
    }

    @Test
    @DisplayName("SD-JWT with wrong issuer signature throws")
    void verifyPresentation_wrongSignature_throws() throws Exception {
        ECKey wrongKey = new ECKeyGenerator(Curve.P_256).generate();
        String issuerDid = "did:key:zWrong";

        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuerDid)
                .claim("vct", "LEARCredentialEmployee")
                .expirationTime(Date.from(Instant.now().plus(1, ChronoUnit.DAYS)))
                .build();

        String issuerJwtString = signJwt(claims, issuerKey);
        String compact = issuerJwtString + "~";

        // Return a DIFFERENT public key than what signed the JWT
        when(didService.resolvePublicKeyFromDid(issuerDid)).thenReturn(wrongKey.toECPublicKey());

        assertThrows(JWTVerificationException.class,
                () -> service.verifyPresentation(compact, "https://v.example.com", "nonce"));
    }

    @Test
    @DisplayName("Expired SD-JWT throws")
    void verifyPresentation_expired_throws() throws Exception {
        String issuerDid = "did:key:zExpired";

        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuerDid)
                .claim("vct", "LEARCredentialEmployee")
                .expirationTime(Date.from(Instant.now().minus(1, ChronoUnit.HOURS)))
                .build();

        String issuerJwtString = signJwt(claims, issuerKey);
        String compact = issuerJwtString + "~";

        when(didService.resolvePublicKeyFromDid(issuerDid)).thenReturn(issuerKey.toECPublicKey());

        assertThrows(JWTVerificationException.class,
                () -> service.verifyPresentation(compact, "https://v.example.com", "nonce"));
    }

    @Test
    @DisplayName("Disclosure digest mismatch throws")
    void verifyPresentation_disclosureDigestMismatch_throws() throws Exception {
        String issuerDid = "did:key:zDigestMismatch";
        String disclosureEncoded = createDisclosure("salt", "name", "Bob");

        // _sd contains a DIFFERENT digest
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuerDid)
                .claim("vct", "LEARCredentialEmployee")
                .claim("_sd", List.of("wrongDigest123"))
                .expirationTime(Date.from(Instant.now().plus(1, ChronoUnit.DAYS)))
                .build();

        String issuerJwtString = signJwt(claims, issuerKey);
        String compact = issuerJwtString + "~" + disclosureEncoded + "~";

        when(didService.resolvePublicKeyFromDid(issuerDid)).thenReturn(issuerKey.toECPublicKey());

        assertThrows(JWTVerificationException.class,
                () -> service.verifyPresentation(compact, "https://v.example.com", "nonce"));
    }

    @Test
    @DisplayName("KB-JWT with wrong nonce throws")
    void verifyPresentation_kbJwtWrongNonce_throws() throws Exception {
        String issuerDid = "did:key:zNonceFail";
        String disclosureEncoded = createDisclosure("salt", "name", "Carol");
        String digest = computeDigest(disclosureEncoded);

        Map<String, Object> cnf = Map.of("jwk", holderKey.toPublicJWK().toJSONObject());
        JWTClaimsSet issuerClaims = new JWTClaimsSet.Builder()
                .issuer(issuerDid)
                .claim("vct", "LEARCredentialEmployee")
                .claim("_sd", List.of(digest))
                .claim("cnf", cnf)
                .expirationTime(Date.from(Instant.now().plus(1, ChronoUnit.DAYS)))
                .build();

        String issuerJwtString = signJwt(issuerClaims, issuerKey);
        String sdHashInput = issuerJwtString + "~" + disclosureEncoded + "~";
        String sdHash = computeSha256(sdHashInput);

        JWTClaimsSet kbClaims = new JWTClaimsSet.Builder()
                .audience("https://verifier.example.com")
                .claim("nonce", "WRONG-NONCE")
                .claim("sd_hash", sdHash)
                .issueTime(new Date())
                .build();
        String kbJwtString = signJwt(kbClaims, holderKey);

        String compact = issuerJwtString + "~" + disclosureEncoded + "~" + kbJwtString;

        when(didService.resolvePublicKeyFromDid(issuerDid)).thenReturn(issuerKey.toECPublicKey());

        assertThrows(JWTVerificationException.class,
                () -> service.verifyPresentation(compact, "https://verifier.example.com", "correct-nonce"));
    }

    @Test
    @DisplayName("KB-JWT with wrong audience throws")
    void verifyPresentation_kbJwtWrongAudience_throws() throws Exception {
        String issuerDid = "did:key:zAudFail";
        String disclosureEncoded = createDisclosure("salt", "name", "Dan");
        String digest = computeDigest(disclosureEncoded);

        Map<String, Object> cnf = Map.of("jwk", holderKey.toPublicJWK().toJSONObject());
        JWTClaimsSet issuerClaims = new JWTClaimsSet.Builder()
                .issuer(issuerDid)
                .claim("vct", "LEARCredentialEmployee")
                .claim("_sd", List.of(digest))
                .claim("cnf", cnf)
                .expirationTime(Date.from(Instant.now().plus(1, ChronoUnit.DAYS)))
                .build();

        String issuerJwtString = signJwt(issuerClaims, issuerKey);
        String sdHashInput = issuerJwtString + "~" + disclosureEncoded + "~";
        String sdHash = computeSha256(sdHashInput);

        JWTClaimsSet kbClaims = new JWTClaimsSet.Builder()
                .audience("https://wrong.example.com")
                .claim("nonce", "nonce1")
                .claim("sd_hash", sdHash)
                .issueTime(new Date())
                .build();
        String kbJwtString = signJwt(kbClaims, holderKey);

        String compact = issuerJwtString + "~" + disclosureEncoded + "~" + kbJwtString;

        when(didService.resolvePublicKeyFromDid(issuerDid)).thenReturn(issuerKey.toECPublicKey());

        assertThrows(JWTVerificationException.class,
                () -> service.verifyPresentation(compact, "https://verifier.example.com", "nonce1"));
    }

    @Test
    @DisplayName("SD-JWT without KB-JWT throws: holder binding is required")
    void verifyPresentation_noKbJwt_throws() throws Exception {
        String issuerDid = "did:key:zNoKb";

        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuerDid)
                .claim("vct", "LEARCredentialEmployee")
                .claim("cnf", Map.of("jwk", holderKey.toPublicJWK().toJSONObject()))
                .expirationTime(Date.from(Instant.now().plus(1, ChronoUnit.DAYS)))
                .build();

        String issuerJwtString = signJwt(claims, issuerKey);
        String compact = issuerJwtString + "~";

        when(didService.resolvePublicKeyFromDid(issuerDid)).thenReturn(issuerKey.toECPublicKey());

        JWTVerificationException exception = assertThrows(JWTVerificationException.class,
                () -> service.verifyPresentation(compact, "https://v.example.com", "nonce"));
        assertTrue(exception.getMessage().contains("without KB-JWT"));
        verifyNoInteractions(issuerTrustValidationPort);
    }

    @Test
    @DisplayName("SD-JWT with no DID issuer and no x5c throws")
    void verifyPresentation_noIssuerKeySource_throws() throws Exception {
        // Issuer is an HTTPS URL, not a DID, and no x5c header
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer("https://issuer.example.com")
                .claim("vct", "LEARCredentialEmployee")
                .expirationTime(Date.from(Instant.now().plus(1, ChronoUnit.DAYS)))
                .build();

        String issuerJwtString = signJwt(claims, issuerKey);
        String compact = issuerJwtString + "~";

        assertThrows(JWTVerificationException.class,
                () -> service.verifyPresentation(compact, "https://v.example.com", "nonce"));
    }

    @Test
    @DisplayName("SD-JWT with RSA x5c header (QTSP scenario) verifies successfully")
    void verifyPresentation_rsaX5cHeader_succeeds() throws Exception {
        // Generate RSA 2048 key pair + self-signed X.509 cert (simulates QTSP)
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        KeyPair rsaKeyPair = keyGen.generateKeyPair();
        RSAPrivateKey rsaPrivKey = (RSAPrivateKey) rsaKeyPair.getPrivate();
        X509Certificate x509Cert = generateSelfSignedCert(rsaKeyPair, "CN=ALTIA Sello,O=ALTIA,C=ES");

        // The issuer is NOT a DID — it's the organizationIdentifier (QTSP cert subject)
        String issuerOrgId = "VATES-A15456585";

        String disclosureEncoded = createDisclosure("salt-rsa", "given_name", "Alice");
        String digest = computeDigest(disclosureEncoded);

        Map<String, Object> cnf = Map.of("jwk", holderKey.toPublicJWK().toJSONObject());
        JWTClaimsSet issuerClaims = new JWTClaimsSet.Builder()
                .issuer(issuerOrgId)
                .claim("vct", "learcredential.employee.sd.1")
                .claim("_sd", List.of(digest))
                .claim("_sd_alg", "SHA-256")
                .claim("cnf", cnf)
                .issueTime(Date.from(Instant.now().minus(1, ChronoUnit.HOURS)))
                .expirationTime(Date.from(Instant.now().plus(1, ChronoUnit.DAYS)))
                .build();

        // Build JWS header with x5c (simulating JadesHeaderBuilderServiceImpl output)
        JWSHeader rsaHeader = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .type(new JOSEObjectType("dc+sd-jwt"))
                .x509CertChain(List.of(com.nimbusds.jose.util.Base64.encode(x509Cert.getEncoded())))
                .build();

        SignedJWT issuerJwt = new SignedJWT(rsaHeader, issuerClaims);
        issuerJwt.sign(new RSASSASigner(rsaPrivKey));
        String issuerJwtString = issuerJwt.serialize();

        // Build KB-JWT (signed by holder with ES256)
        String sdHashInput = issuerJwtString + "~" + disclosureEncoded + "~";
        String sdHash = computeSha256(sdHashInput);

        String expectedAud = "did:key:zVerifier123";
        String expectedNonce = "test-nonce-rsa";

        JWTClaimsSet kbClaims = new JWTClaimsSet.Builder()
                .audience(expectedAud)
                .claim("nonce", expectedNonce)
                .claim("sd_hash", sdHash)
                .issueTime(new Date())
                .build();
        String kbJwtString = signJwt(kbClaims, holderKey);

        String compact = issuerJwtString + "~" + disclosureEncoded + "~" + kbJwtString;

        // No DID resolution should be called — x5c path should be used
        when(issuerTrustValidationPort.validate(any(), any(), eq(issuerOrgId))).thenReturn(TRUSTED);

        SdJwtVerificationResult result = service.verifyPresentation(compact, expectedAud, expectedNonce);

        assertNotNull(result);
        assertEquals("learcredential.employee.sd.1", result.vct());
        assertEquals("Alice", result.resolvedClaims().get("given_name"));
        assertNotNull(result.holderKey());

        // Verify DID service was NOT called (x5c path used instead)
        verify(didService, never()).resolvePublicKeyFromDid(anyString());
    }

    @Test
    @DisplayName("SD-JWT with RSA x5c built via manual JSON header (QTSP sign-hash scenario) verifies")
    void verifyPresentation_manualJsonHeaderRsaX5c_succeeds() throws Exception {
        // Generate RSA key pair + self-signed X.509 cert
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        KeyPair rsaKeyPair = keyGen.generateKeyPair();
        RSAPrivateKey rsaPrivKey = (RSAPrivateKey) rsaKeyPair.getPrivate();
        X509Certificate cert = generateSelfSignedCert(rsaKeyPair, "CN=Test Seal,O=TEST,C=ES");

        // Build header as JSON map (exactly like JadesHeaderBuilderServiceImpl)
        String certB64 = java.util.Base64.getEncoder().encodeToString(cert.getEncoded());
        Map<String, Object> headerMap = new LinkedHashMap<>();
        headerMap.put("alg", "RS256");
        headerMap.put("typ", "dc+sd-jwt");
        headerMap.put("x5c", List.of(certB64));
        String headerJson = new ObjectMapper().writeValueAsString(headerMap);

        // Build payload
        String issuerOrgId = "VATES-TEST123";
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", issuerOrgId);
        payload.put("vct", "learcredential.employee.sd.1");
        payload.put("iat", Instant.now().minus(1, ChronoUnit.HOURS).getEpochSecond());
        payload.put("exp", Instant.now().plus(1, ChronoUnit.DAYS).getEpochSecond());
        payload.put("cnf", Map.of("jwk", holderKey.toPublicJWK().toJSONObject()));
        String payloadJson = new ObjectMapper().writeValueAsString(payload);

        // Sign using raw sign-hash approach (same as mock QTSP)
        String headerB64Url = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(headerJson.getBytes(StandardCharsets.UTF_8));
        String payloadB64Url = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        String signingInput = headerB64Url + "." + payloadB64Url;

        // Compute SHA-256 hash and sign with NONEwithRSA + DigestInfo (mock QTSP approach)
        byte[] sha256Hash = MessageDigest.getInstance("SHA-256")
                .digest(signingInput.getBytes(StandardCharsets.US_ASCII));

        byte[] digestInfoPrefix = {
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, (byte) 0x86,
                0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
                0x00, 0x04, 0x20
        };
        byte[] dataToSign = new byte[digestInfoPrefix.length + sha256Hash.length];
        System.arraycopy(digestInfoPrefix, 0, dataToSign, 0, digestInfoPrefix.length);
        System.arraycopy(sha256Hash, 0, dataToSign, digestInfoPrefix.length, sha256Hash.length);

        Signature sig = Signature.getInstance("NONEwithRSA");
        sig.initSign(rsaPrivKey);
        sig.update(dataToSign);
        byte[] signatureBytes = sig.sign();

        String signatureB64Url = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(signatureBytes);

        String issuerJwtString = signingInput + "." + signatureB64Url;

        String compact = withKeyBindingJwt(issuerJwtString + "~", "https://v.example.com", "nonce");

        when(issuerTrustValidationPort.validate(any(), any(), eq(issuerOrgId))).thenReturn(TRUSTED);

        SdJwtVerificationResult result = service.verifyPresentation(compact, "https://v.example.com", "nonce");

        assertNotNull(result);
        assertEquals("learcredential.employee.sd.1", result.vct());
        verify(didService, never()).resolvePublicKeyFromDid(anyString());
    }

    @Test
    @DisplayName("SD-JWT with did:elsi issuer + x5c header succeeds (x5c takes priority over unsupported DID)")
    void verifyPresentation_didElsiIssuerWithX5c_succeedsViaX5c() throws Exception {
        // This reproduces the likely STG scenario: the issuer sets iss="did:elsi:VATES-..."
        // but the JWT is signed by the QTSP with x5c in the header.
        // Before the fix, the verifier tried DID resolution first and failed
        // because did:elsi is not supported. After the fix, x5c takes priority.
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        KeyPair rsaKeyPair = keyGen.generateKeyPair();
        RSAPrivateKey rsaPrivKey = (RSAPrivateKey) rsaKeyPair.getPrivate();
        X509Certificate cert = generateSelfSignedCert(rsaKeyPair, "CN=ALTIA Sello,O=ALTIA,C=ES");

        // iss is did:elsi:... (NOT did:key:) — this is what extractIssuerIdFromNode
        // returns when it falls through to the "id" field of DetailedIssuer
        String issuerDidElsi = "did:elsi:VATES-A15456585";

        JWTClaimsSet issuerClaims = new JWTClaimsSet.Builder()
                .issuer(issuerDidElsi)
                .claim("vct", "learcredential.employee.sd.1")
                .claim("cnf", Map.of("jwk", holderKey.toPublicJWK().toJSONObject()))
                .issueTime(Date.from(Instant.now().minus(1, ChronoUnit.HOURS)))
                .expirationTime(Date.from(Instant.now().plus(1, ChronoUnit.DAYS)))
                .build();

        JWSHeader rsaHeader = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .type(new JOSEObjectType("dc+sd-jwt"))
                .x509CertChain(List.of(com.nimbusds.jose.util.Base64.encode(cert.getEncoded())))
                .build();

        SignedJWT issuerJwt = new SignedJWT(rsaHeader, issuerClaims);
        issuerJwt.sign(new RSASSASigner(rsaPrivKey));
        String compact = withKeyBindingJwt(issuerJwt.serialize() + "~", "https://v.example.com", "nonce");

        when(issuerTrustValidationPort.validate(any(), any(), eq(issuerDidElsi))).thenReturn(TRUSTED);

        SdJwtVerificationResult result = service.verifyPresentation(compact, "https://v.example.com", "nonce");

        assertNotNull(result);
        assertEquals("learcredential.employee.sd.1", result.vct());
        // x5c path used, DID service NOT called
        verify(didService, never()).resolvePublicKeyFromDid(anyString());
    }

    // --- Helpers ---

    private String signJwt(JWTClaimsSet claims, ECKey key) throws Exception {
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256)
                .keyID(key.getKeyID())
                .build();
        SignedJWT jwt = new SignedJWT(header, claims);
        jwt.sign(new ECDSASigner(key));
        return jwt.serialize();
    }

    private String withKeyBindingJwt(String sdJwtWithoutKb, String aud, String nonce) throws Exception {
        JWTClaimsSet kbClaims = new JWTClaimsSet.Builder()
                .audience(aud)
                .claim("nonce", nonce)
                .claim("sd_hash", computeSha256(sdJwtWithoutKb))
                .issueTime(new Date())
                .build();
        return sdJwtWithoutKb + signJwt(kbClaims, holderKey);
    }

    private String createDisclosure(String salt, String claimName, Object claimValue) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        String json = mapper.writeValueAsString(List.of(salt, claimName, claimValue));
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private String computeDigest(String encoded) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(encoded.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
    }

    private String computeSha256(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(input.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
    }

    // ── issuer trust through the trust validation service ──────────────

    @Test
    @DisplayName("The x5c chain, the vct and the issuer are sent to the trust validation service")
    void verifyPresentation_x5c_sendsChainTypeAndIssuerToTheTrustValidation() throws Exception {
        X5cPresentation presentation = x5cPresentation();
        when(issuerTrustValidationPort.validate(any(), any(), any())).thenReturn(TRUSTED);

        service.verifyPresentation(presentation.compact(), presentation.audience(), presentation.nonce());

        verify(issuerTrustValidationPort).validate(
                List.of(presentation.certificate()), "learcredential.employee.sd.1", ISSUER_ORG_ID);
    }

    @Test
    @DisplayName("An issuer the trust validation does not trust is IssuerNotTrusted, not a signature error")
    void verifyPresentation_issuerNotTrusted_throwsIssuerNotAuthorized() throws Exception {
        X5cPresentation presentation = x5cPresentation();
        when(issuerTrustValidationPort.validate(any(), any(), any()))
                .thenReturn(new IssuerTrust.NotTrusted("not in the issuers list"));
        String compact = presentation.compact();
        String audience = presentation.audience();
        String nonce = presentation.nonce();

        assertThrows(IssuerNotAuthorizedException.class, () -> service.verifyPresentation(compact, audience, nonce));
    }

    @Test
    @DisplayName("A trust validation that cannot answer is TrustListUnavailable")
    void verifyPresentation_trustValidationUnavailable_throwsTrustListUnavailable() throws Exception {
        X5cPresentation presentation = x5cPresentation();
        when(issuerTrustValidationPort.validate(any(), any(), any()))
                .thenReturn(new IssuerTrust.Unavailable("no answer"));
        String compact = presentation.compact();
        String audience = presentation.audience();
        String nonce = presentation.nonce();

        assertThrows(TrustListUnavailableException.class, () -> service.verifyPresentation(compact, audience, nonce));
    }

    private record X5cPresentation(String compact, String audience, String nonce, X509Certificate certificate) {
    }

    private X5cPresentation x5cPresentation() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        KeyPair rsaKeyPair = keyGen.generateKeyPair();
        X509Certificate x509Cert = generateSelfSignedCert(rsaKeyPair, "CN=QTSP,O=Vintegris,C=ES");

        String disclosureEncoded = createDisclosure("salt-trust", "given_name", "Alice");
        String digest = computeDigest(disclosureEncoded);

        Map<String, Object> cnf = Map.of("jwk", holderKey.toPublicJWK().toJSONObject());
        JWTClaimsSet issuerClaims = new JWTClaimsSet.Builder()
                .issuer(ISSUER_ORG_ID)
                .claim("vct", "learcredential.employee.sd.1")
                .claim("_sd", List.of(digest))
                .claim("_sd_alg", "SHA-256")
                .claim("cnf", cnf)
                .issueTime(Date.from(Instant.now().minus(1, ChronoUnit.HOURS)))
                .expirationTime(Date.from(Instant.now().plus(1, ChronoUnit.DAYS)))
                .build();

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .type(new JOSEObjectType("dc+sd-jwt"))
                .x509CertChain(List.of(com.nimbusds.jose.util.Base64.encode(x509Cert.getEncoded())))
                .build();

        SignedJWT issuerJwt = new SignedJWT(header, issuerClaims);
        issuerJwt.sign(new RSASSASigner((java.security.interfaces.RSAPrivateKey) rsaKeyPair.getPrivate()));
        String issuerJwtString = issuerJwt.serialize();

        String sdHash = computeSha256(issuerJwtString + "~" + disclosureEncoded + "~");
        String expectedAud = "did:key:zVerifier";
        String expectedNonce = "nonce-trust";

        JWTClaimsSet kbClaims = new JWTClaimsSet.Builder()
                .audience(expectedAud)
                .claim("nonce", expectedNonce)
                .claim("sd_hash", sdHash)
                .issueTime(new Date())
                .build();
        String compact = issuerJwtString + "~" + disclosureEncoded + "~" + signJwt(kbClaims, holderKey);
        return new X5cPresentation(compact, expectedAud, expectedNonce, x509Cert);
    }

    private static X509Certificate generateSelfSignedCert(KeyPair keyPair, String dn) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        X500Name x500Name = new X500Name(dn);
        Date notBefore = new Date(System.currentTimeMillis() - 86400_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 365L * 86400_000L);
        String algorithm = keyPair.getPrivate().getAlgorithm().equals("RSA") ? "SHA256WithRSA" : "SHA256WithECDSA";

        ContentSigner signer = new JcaContentSignerBuilder(algorithm)
                .setProvider("BC")
                .build(keyPair.getPrivate());

        X509CertificateHolder holder = new JcaX509v3CertificateBuilder(
                x500Name, BigInteger.valueOf(System.currentTimeMillis()),
                notBefore, notAfter, x500Name, keyPair.getPublic()
        ).build(signer);

        return new JcaX509CertificateConverter()
                .setProvider("BC")
                .getCertificate(holder);
    }
}
