package es.in2.vcverifier.verifier.infrastructure.adapter.statuslist;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.in2.vcverifier.shared.crypto.DIDService;
import es.in2.vcverifier.shared.domain.exception.FailedCommunicationException;
import es.in2.vcverifier.shared.domain.exception.SsrfProtectionException;
import es.in2.vcverifier.shared.domain.util.SafeUrlValidator;
import es.in2.vcverifier.verifier.domain.exception.CredentialException;
import es.in2.vcverifier.verifier.domain.exception.StatusListCredentialException;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.security.auth.x500.X500Principal;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.zip.Deflater;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Covers the signature verification (SEC-S5), claim validation, SSRF guard (SEC-14) and HTTP branches of
 * {@link TokenStatusListVerifier} with real signed Token Status List JWTs.
 */
@ExtendWith(MockitoExtension.class)
class TokenStatusListVerifierParseAndFetchTest {

    private static final String DID = "did:key:zStatusListIssuer";
    private static final String URL = "https://example.com/status/1";
    private static final String HOLDER = "VATES-B12345678";
    private static final String ATTESTATION_ISSUER = "did:elsi:" + HOLDER;

    @Mock
    private DIDService didService;
    @Mock
    private SafeUrlValidator safeUrlValidator;
    @Mock
    private HttpClient httpClient;
    private TokenStatusListVerifier verifier;
    private KeyPair ecKeyPair;

    @BeforeAll
    static void registerBouncyCastle() {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @BeforeEach
    void setUp() throws Exception {
        verifier = new TokenStatusListVerifier(httpClient, new ObjectMapper(), safeUrlValidator, didService);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        ecKeyPair = generator.generateKeyPair();
    }

    // --- DID-based signature verification ---

    @Test
    void parse_didIssuer_validSignature_returnsData() throws Exception {
        when(didService.resolvePublicKeyFromDid(DID)).thenReturn(ecKeyPair.getPublic());
        String jwt = signEc(claims(DID, Map.of("bits", 1, "lst", lst(new byte[]{(byte) 0x80}))));

        var data = verifier.parseTokenStatusList(jwt, DID);

        assertEquals(DID, data.issuer());
        assertEquals(1, data.bitsPerEntry());
        assertEquals((byte) 0x80, data.rawBytes()[0]);
    }

    @Test
    void parse_didIssuer_rsaKey_validSignature_returnsData() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        KeyPair rsaPair = rsa.generateKeyPair();
        when(didService.resolvePublicKeyFromDid(DID)).thenReturn(rsaPair.getPublic());
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256),
                claims(DID, Map.of("bits", 1, "lst", lst(new byte[]{0x01}))));
        jwt.sign(new RSASSASigner(rsaPair.getPrivate()));

        var data = verifier.parseTokenStatusList(jwt.serialize(), DID);

        assertEquals(1, data.bitsPerEntry());
    }

    @Test
    void parse_didIssuer_wrongKey_throwsSignatureFailure() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        when(didService.resolvePublicKeyFromDid(DID)).thenReturn(generator.generateKeyPair().getPublic());
        String jwt = signEc(claims(DID, Map.of("bits", 1, "lst", lst(new byte[]{1}))));

        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.parseTokenStatusList(jwt, DID));

        assertTrue(ex.getMessage().contains("signature verification failed (DID"));
    }

    @Test
    void parse_didIssuer_unsupportedKeyType_throws() throws Exception {
        PublicKey unsupportedKey = mock(PublicKey.class);
        when(unsupportedKey.getAlgorithm()).thenReturn("DSA");
        when(didService.resolvePublicKeyFromDid(DID)).thenReturn(unsupportedKey);
        String jwt = signEc(claims(DID, Map.of("bits", 1, "lst", lst(new byte[]{1}))));

        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.parseTokenStatusList(jwt, DID));

        assertTrue(ex.getMessage().contains("unsupported key type: DSA"));
    }

    @Test
    void parse_didResolutionFails_wrapsInStatusListException() throws Exception {
        when(didService.resolvePublicKeyFromDid(DID)).thenThrow(new IllegalStateException("boom"));
        String jwt = signEc(claims(DID, Map.of("bits", 1, "lst", lst(new byte[]{1}))));

        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.parseTokenStatusList(jwt, DID));

        assertTrue(ex.getMessage().contains("signature verification error"));
    }

    @Test
    void parse_noX5cAndNonDidIssuer_throws() throws Exception {
        String jwt = signEc(claims("https://issuer.example", Map.of("bits", 1, "lst", lst(new byte[]{1}))));

        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.parseTokenStatusList(jwt, DID));

        assertTrue(ex.getMessage().contains("no x5c header and no DID issuer"));
    }

    @Test
    void parse_noIssuer_throws() throws Exception {
        String jwt = signEc(claims(null, Map.of("bits", 1, "lst", lst(new byte[]{1}))));

        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.parseTokenStatusList(jwt, DID));

        assertTrue(ex.getMessage().contains("no x5c header and no DID issuer"));
    }

    @Test
    void parse_malformedJwt_throws() {
        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.parseTokenStatusList("not-a-jwt", DID));

        assertTrue(ex.getMessage().contains("Error parsing"));
    }

    // --- x5c-based signature verification ---

    @Test
    void parse_x5c_validSignature_returnsData() throws Exception {
        X509Certificate cert = selfSigned(ecKeyPair, HOLDER);
        String jwt = signEcWithX5c(claims(null, Map.of("bits", 2, "lst", lst(new byte[]{0x40}))), cert);

        var data = verifier.parseTokenStatusList(jwt, ATTESTATION_ISSUER);

        assertEquals(2, data.bitsPerEntry());
    }

    @Test
    void parse_x5c_signedWithOtherKey_throwsSignatureFailure() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        X509Certificate certOfOtherKey = selfSigned(generator.generateKeyPair(), HOLDER);
        String jwt = signEcWithX5c(claims(null, Map.of("bits", 1, "lst", lst(new byte[]{1}))), certOfOtherKey);

        var ex = assertThrows(StatusListCredentialException.class,
                () -> verifier.parseTokenStatusList(jwt, ATTESTATION_ISSUER));

        assertTrue(ex.getMessage().contains("(x5c)"));
    }

    @Test
    void parse_x5c_garbageCertificate_wrapsInStatusListException() throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256)
                .x509CertChain(List.of(Base64.encode(new byte[]{1, 2, 3}))).build(),
                claims(null, Map.of("bits", 1, "lst", lst(new byte[]{1}))));
        jwt.sign(new ECDSASigner((ECPrivateKey) ecKeyPair.getPrivate()));

        String serialized = jwt.serialize();

        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.parseTokenStatusList(serialized, DID));

        assertTrue(ex.getMessage().contains("signature verification error"));
    }

    // --- EUD-401: the list must be signed by the issuer of the attestation ---

    @Test
    void parse_x5c_selfSignedWithoutHolder_isRejected() throws Exception {
        X509Certificate selfSigned = selfSigned(ecKeyPair, null);
        String jwt = signEcWithX5c(claims(null, Map.of("bits", 1, "lst", lst(new byte[]{0}))), selfSigned);

        var ex = assertThrows(StatusListCredentialException.class,
                () -> verifier.parseTokenStatusList(jwt, ATTESTATION_ISSUER));

        assertTrue(ex.getMessage().contains("not signed by the issuer of the attestation"));
        assertTrue(ex.getMessage().contains("has no organizationIdentifier"));
    }

    @Test
    void parse_x5c_certificateOfAnotherHolder_isRejected() throws Exception {
        X509Certificate otherHolder = selfSigned(ecKeyPair, "VATES-A87654321");
        String jwt = signEcWithX5c(claims(ATTESTATION_ISSUER, Map.of("bits", 1, "lst", lst(new byte[]{0}))),
                otherHolder);

        var ex = assertThrows(StatusListCredentialException.class,
                () -> verifier.parseTokenStatusList(jwt, ATTESTATION_ISSUER));

        assertTrue(ex.getMessage().contains("belongs to VATES-A87654321"));
    }

    @Test
    void parse_x5c_anotherCertificateOfTheSameHolder_isAccepted() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        ecKeyPair = generator.generateKeyPair(); // a rotated key: not the one of the attestation
        X509Certificate rotated = selfSigned(ecKeyPair, HOLDER);
        String jwt = signEcWithX5c(claims(null, Map.of("bits", 1, "lst", lst(new byte[]{(byte) 0x80}))), rotated);

        var data = verifier.parseTokenStatusList(jwt, ATTESTATION_ISSUER);

        assertEquals((byte) 0x80, data.rawBytes()[0]);
    }

    @Test
    void parse_x5c_attestationIssuerWithoutDidPrefix_isAccepted() throws Exception {
        String jwt = signEcWithX5c(claims(null, Map.of("bits", 1, "lst", lst(new byte[]{0}))),
                selfSigned(ecKeyPair, HOLDER));

        var data = verifier.parseTokenStatusList(jwt, HOLDER);

        assertEquals(1, data.bitsPerEntry());
    }

    @Test
    void parse_x5c_multiValuedRdnWithTheIssuerAsOrganizationName_isRejected() throws Exception {
        // The holder is the organizationIdentifier, never another attribute of the same RDN
        X509Certificate cert = selfSignedWithSubject(ecKeyPair,
                "CN=status-list-issuer, O=" + HOLDER + "+OID.2.5.4.97=VATES-A87654321");
        String jwt = signEcWithX5c(claims(null, Map.of("bits", 1, "lst", lst(new byte[]{0}))), cert);

        var ex = assertThrows(StatusListCredentialException.class,
                () -> verifier.parseTokenStatusList(jwt, ATTESTATION_ISSUER));

        assertTrue(ex.getMessage().contains("belongs to VATES-A87654321"));
    }

    @Test
    void parse_x5c_multiValuedRdnWithTheIssuerAsOrganizationIdentifier_isAccepted() throws Exception {
        X509Certificate cert = selfSignedWithSubject(ecKeyPair,
                "CN=status-list-issuer, O=VATES-A87654321+OID.2.5.4.97=" + HOLDER);
        String jwt = signEcWithX5c(claims(null, Map.of("bits", 1, "lst", lst(new byte[]{0}))), cert);

        var data = verifier.parseTokenStatusList(jwt, ATTESTATION_ISSUER);

        assertEquals(1, data.bitsPerEntry());
    }

    @Test
    void parse_x5c_moreThanOneOrganizationIdentifier_isRejected() throws Exception {
        X509Certificate cert = selfSignedWithSubject(ecKeyPair,
                "CN=status-list-issuer, OID.2.5.4.97=" + HOLDER + ", OID.2.5.4.97=VATES-A87654321");
        String jwt = signEcWithX5c(claims(null, Map.of("bits", 1, "lst", lst(new byte[]{0}))), cert);

        var ex = assertThrows(StatusListCredentialException.class,
                () -> verifier.parseTokenStatusList(jwt, ATTESTATION_ISSUER));

        assertTrue(ex.getMessage().contains("more than one organizationIdentifier"));
    }

    @Test
    void parse_x5c_moreThanOneOrganizationIdentifierInOneRdn_isRejected() throws Exception {
        X509Certificate cert = selfSignedWithSubject(ecKeyPair,
                "CN=status-list-issuer, OID.2.5.4.97=" + HOLDER + "+OID.2.5.4.97=VATES-A87654321");
        String jwt = signEcWithX5c(claims(null, Map.of("bits", 1, "lst", lst(new byte[]{0}))), cert);

        var ex = assertThrows(StatusListCredentialException.class,
                () -> verifier.parseTokenStatusList(jwt, ATTESTATION_ISSUER));

        assertTrue(ex.getMessage().contains("more than one organizationIdentifier"));
    }

    @Test
    void parse_didIssuerOtherThanTheAttestationIssuer_isRejectedWithoutResolvingIt() throws Exception {
        String jwt = signEc(claims(DID, Map.of("bits", 1, "lst", lst(new byte[]{0}))));

        var ex = assertThrows(StatusListCredentialException.class,
                () -> verifier.parseTokenStatusList(jwt, "did:key:zAttestationIssuer"));

        assertTrue(ex.getMessage().contains("not signed by the issuer of the attestation (DID: " + DID));
        verifyNoInteractions(didService);
    }

    @Test
    void parse_attestationWithoutIssuer_isRejected() throws Exception {
        String jwt = signEcWithX5c(claims(null, Map.of("bits", 1, "lst", lst(new byte[]{0}))),
                selfSigned(ecKeyPair, HOLDER));

        var withoutIssuer = assertThrows(StatusListCredentialException.class,
                () -> verifier.parseTokenStatusList(jwt, null));
        var blankIssuer = assertThrows(StatusListCredentialException.class,
                () -> verifier.parseTokenStatusList(jwt, " "));

        assertTrue(withoutIssuer.getMessage().contains("the attestation has no issuer"));
        assertTrue(blankIssuer.getMessage().contains("the attestation has no issuer"));
    }

    @Test
    void isRevoked_listOfAnotherHolderWithTheEntryNotSet_isRejectedNotValid() throws Exception {
        // A forged list that would clear a revoked attestation (issue reproduction, AC-02)
        stubHttp(200, signEcWithX5c(claims(ATTESTATION_ISSUER, Map.of("bits", 1, "lst", lst(new byte[]{0}))),
                selfSigned(ecKeyPair, null)));

        assertThrows(StatusListCredentialException.class,
                () -> verifier.isRevoked(URL, "0", "revocation", ATTESTATION_ISSUER));
    }

    // --- status_list claim validation ---

    @Test
    void parse_missingStatusList_throws() throws Exception {
        stubDidKey();
        String jwt = signEc(new JWTClaimsSet.Builder().issuer(DID).build());

        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.parseTokenStatusList(jwt, DID));

        assertTrue(ex.getMessage().contains("'status_list'"));
    }

    @Test
    void parse_statusListNotObject_throws() throws Exception {
        stubDidKey();
        String jwt = signEc(new JWTClaimsSet.Builder().issuer(DID).claim("status_list", "text").build());

        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.parseTokenStatusList(jwt, DID));

        assertTrue(ex.getMessage().contains("'status_list'"));
    }

    @Test
    void parse_missingBits_throws() throws Exception {
        stubDidKey();
        String jwt = signEc(claims(DID, Map.of("lst", lst(new byte[]{1}))));

        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.parseTokenStatusList(jwt, DID));

        assertTrue(ex.getMessage().contains("'bits'"));
    }

    @Test
    void parse_bitsNotNumeric_throws() throws Exception {
        stubDidKey();
        String jwt = signEc(claims(DID, Map.of("bits", "one", "lst", lst(new byte[]{1}))));

        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.parseTokenStatusList(jwt, DID));

        assertTrue(ex.getMessage().contains("'bits'"));
    }

    @Test
    void parse_missingLst_throws() throws Exception {
        stubDidKey();
        String jwt = signEc(claims(DID, Map.of("bits", 1)));

        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.parseTokenStatusList(jwt, DID));

        assertTrue(ex.getMessage().contains("'lst'"));
    }

    @Test
    void parse_blankLst_throws() throws Exception {
        stubDidKey();
        String jwt = signEc(claims(DID, Map.of("bits", 1, "lst", "  ")));

        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.parseTokenStatusList(jwt, DID));

        assertTrue(ex.getMessage().contains("'lst'"));
    }

    @Test
    void parse_lstNotTextual_throws() throws Exception {
        stubDidKey();
        String jwt = signEc(claims(DID, Map.of("bits", 1, "lst", 42)));

        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.parseTokenStatusList(jwt, DID));

        assertTrue(ex.getMessage().contains("'lst'"));
    }

    // --- isRevoked end to end ---

    @Test
    void isRevoked_revokedEntry_returnsTrue() throws Exception {
        stubDidKey();
        stubHttp(200, signEc(claims(DID, Map.of("bits", 1, "lst", lst(new byte[]{(byte) 0x80})))));

        assertTrue(verifier.isRevoked(URL, "0", "revocation", DID));

        verify(safeUrlValidator).validate(URL);
    }

    @Test
    void isRevoked_validEntry_returnsFalse() throws Exception {
        stubDidKey();
        stubHttp(200, signEc(claims(DID, Map.of("bits", 1, "lst", lst(new byte[]{(byte) 0x80})))));

        assertFalse(verifier.isRevoked(URL, "1", "revocation", DID));

        verify(safeUrlValidator).validate(URL);
    }

    @Test
    void isRevoked_unsafeUrl_isRejectedBeforeAnyHttpCall() {
        doThrow(new SsrfProtectionException("Private network addresses are not allowed"))
                .when(safeUrlValidator).validate(URL);

        var ex = assertThrows(SsrfProtectionException.class, () -> verifier.isRevoked(URL, "0", "revocation", DID));

        assertTrue(ex.getMessage().contains("Private network"));
        verify(safeUrlValidator).validate(URL);
        verifyNoInteractions(httpClient, didService);
    }

    @Test
    void isRevoked_indexBeyondList_throwsCredentialException() throws Exception {
        stubDidKey();
        stubHttp(200, signEc(claims(DID, Map.of("bits", 1, "lst", lst(new byte[]{0})))));

        var ex = assertThrows(CredentialException.class, () -> verifier.isRevoked(URL, "8", "revocation", DID));

        assertTrue(ex.getMessage().contains("statusListIndex out of range"));
        assertTrue(ex.getMessage().contains("totalEntries=8"));
    }

    @Test
    void isRevoked_httpServerError_throwsFailedCommunication() throws Exception {
        stubHttp(500, "");

        var ex = assertThrows(FailedCommunicationException.class, () -> verifier.isRevoked(URL, "0", "revocation", DID));

        assertTrue(ex.getMessage().contains("500"));
        verify(safeUrlValidator).validate(URL);
    }

    @Test
    void isRevoked_interrupted_throwsFailedCommunicationAndKeepsInterruptFlag() throws Exception {
        when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenThrow(new InterruptedException("stop"));

        try {
            assertThrows(FailedCommunicationException.class, () -> verifier.isRevoked(URL, "0", "revocation", DID));
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

    // --- decompression edge case ---

    @Test
    void decodeLst_truncatedGzip_throws() {
        String truncatedGzip = Base64URL.encode(new byte[]{0x1F, (byte) 0x8B, 0x08}).toString();

        var ex = assertThrows(StatusListCredentialException.class, () -> verifier.decodeLst(truncatedGzip));

        assertTrue(ex.getMessage().contains("Failed to decompress"));
    }

    // --- helpers ---

    private void stubDidKey() {
        when(didService.resolvePublicKeyFromDid(DID)).thenReturn(ecKeyPair.getPublic());
    }

    @SuppressWarnings("unchecked")
    private void stubHttp(int status, String body) throws Exception {
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(status);
        if (status == 200) {
            when(response.body()).thenReturn(body); // the body is only read from a successful response
        }
        when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(response);
    }

    private static JWTClaimsSet claims(String issuer, Map<String, Object> statusList) {
        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder().subject(URL).claim("status_list", statusList);
        if (issuer != null) {
            builder.issuer(issuer);
        }
        return builder.build();
    }

    private String signEc(JWTClaimsSet claims) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.ES256), claims);
        jwt.sign(new ECDSASigner((ECPrivateKey) ecKeyPair.getPrivate()));
        return jwt.serialize();
    }

    private String signEcWithX5c(JWTClaimsSet claims, X509Certificate cert) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256)
                .x509CertChain(List.of(Base64.encode(cert.getEncoded()))).build(), claims);
        jwt.sign(new ECDSASigner((ECPrivateKey) ecKeyPair.getPrivate()));
        return jwt.serialize();
    }

    private static String lst(byte[] raw) {
        Deflater deflater = new Deflater();
        deflater.setInput(raw);
        deflater.finish();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[256];
        while (!deflater.finished()) {
            out.write(buffer, 0, deflater.deflate(buffer));
        }
        deflater.end();
        return Base64URL.encode(out.toByteArray()).toString();
    }

    private static X509Certificate selfSigned(KeyPair pair, String organizationIdentifier) throws Exception {
        return selfSignedWithSubject(pair, organizationIdentifier == null
                ? "CN=status-list-issuer"
                : "CN=status-list-issuer, O=Test, OID.2.5.4.97=" + organizationIdentifier);
    }

    private static X509Certificate selfSignedWithSubject(KeyPair pair, String distinguishedName) throws Exception {
        X500Principal subject = new X500Principal(distinguishedName);
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithECDSA").setProvider("BC").build(pair.getPrivate());
        var builder = new JcaX509v3CertificateBuilder(subject, BigInteger.valueOf(System.nanoTime()),
                new Date(System.currentTimeMillis() - 60_000), new Date(System.currentTimeMillis() + 3_600_000),
                subject, pair.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer));
    }
}
