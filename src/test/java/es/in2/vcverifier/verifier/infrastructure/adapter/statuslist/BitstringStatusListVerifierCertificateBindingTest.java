package es.in2.vcverifier.verifier.infrastructure.adapter.statuslist;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.in2.vcverifier.shared.config.BackendConfig;
import es.in2.vcverifier.shared.crypto.AiaCertificateChainResolver;
import es.in2.vcverifier.shared.crypto.CertificateChainValidatorImpl;
import es.in2.vcverifier.shared.crypto.CertificateValidationServiceImpl;
import es.in2.vcverifier.shared.domain.exception.FailedCommunicationException;
import es.in2.vcverifier.shared.domain.util.SafeUrlValidator;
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
import java.security.Security;
import java.security.interfaces.ECPrivateKey;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * EUD-401 on the Bitstring Status List with real certificates: the list certificate is checked by the
 * real {@link CertificateValidationServiceImpl} against the issuer of the attestation (AC-03, EC-01).
 * Only the outbound calls are simulated: the HTTP fetch of the list and the AIA completion of its chain.
 */
@ExtendWith(MockitoExtension.class)
class BitstringStatusListVerifierCertificateBindingTest {

    private static final String URL = "https://example.com/status/1";
    private static final String HOLDER = "VATES-B12345678";
    private static final String ATTESTATION_ISSUER = "did:elsi:" + HOLDER;
    private static final byte[] NOTHING_REVOKED = new byte[16];

    @Mock
    private HttpClient httpClient;
    @Mock
    private SafeUrlValidator safeUrlValidator;
    @Mock
    private AiaCertificateChainResolver aiaResolver;
    @Mock
    private BackendConfig backendConfig;

    private BitstringStatusListVerifier verifier;

    @BeforeAll
    static void registerBouncyCastle() {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @BeforeEach
    void setUp() {
        lenient().when(backendConfig.isX5cChainValidationBypassed()).thenReturn(false);
        lenient().when(aiaResolver.completeChain(anyList())).thenAnswer(invocation -> invocation.getArgument(0));
        var certificateValidationService = new CertificateValidationServiceImpl(
                new CertificateChainValidatorImpl(aiaResolver), backendConfig);
        verifier = new BitstringStatusListVerifier(certificateValidationService,
                new StatusListCredentialServiceImpl(new ObjectMapper()), httpClient, safeUrlValidator);
    }

    @Test
    void isRevoked_listSignedWithAnotherCertificateOfTheSameHolder_isAccepted() throws Exception {
        // EC-01: rotation or a single-use QTSP certificate; not the certificate of the attestation
        KeyPair rotatedKey = newEcKeyPair();
        stubHttpOk(signedList(ATTESTATION_ISSUER, selfSigned(rotatedKey, HOLDER), rotatedKey));

        assertFalse(verifier.isRevoked(URL, "3", "revocation", ATTESTATION_ISSUER));
    }

    @Test
    void isRevoked_listSignedWithACertificateOfAnotherHolder_isRejected() throws Exception {
        // AC-03: a list that claims the issuer of the attestation but is signed by another holder
        KeyPair otherKey = newEcKeyPair();
        stubHttpOk(signedList(ATTESTATION_ISSUER, selfSigned(otherKey, "VATES-A87654321"), otherKey));

        var ex = assertThrows(StatusListCredentialException.class,
                () -> verifier.isRevoked(URL, "3", "revocation", ATTESTATION_ISSUER));

        assertTrue(ex.getMessage().contains("not signed by the issuer of the attestation"));
    }

    @Test
    void isRevoked_listSignedWithACertificateWithoutHolder_isRejected() throws Exception {
        KeyPair key = newEcKeyPair();
        stubHttpOk(signedList(ATTESTATION_ISSUER, selfSigned(key, null), key));

        assertThrows(StatusListCredentialException.class,
                () -> verifier.isRevoked(URL, "3", "revocation", ATTESTATION_ISSUER));
    }

    @Test
    void isRevoked_attestationIssuerWithAndWithoutDidElsiPrefix_bothBindToTheHolder() throws Exception {
        KeyPair key = newEcKeyPair();
        String list = signedList(ATTESTATION_ISSUER, selfSigned(key, HOLDER), key);
        stubHttpOk(list);

        assertFalse(verifier.isRevoked(URL, "3", "revocation", ATTESTATION_ISSUER));
        assertFalse(verifier.isRevoked(URL, "3", "revocation", HOLDER));
    }

    @Test
    void isRevoked_listOfTheHolderSignedWithAnotherKey_isRejected() throws Exception {
        // EC-04: the certificate is the holder's, the signature is not made with its key
        KeyPair certificateKey = newEcKeyPair();
        stubHttpOk(signedList(ATTESTATION_ISSUER, selfSigned(certificateKey, HOLDER), newEcKeyPair()));

        assertThrows(StatusListCredentialException.class,
                () -> verifier.isRevoked(URL, "3", "revocation", ATTESTATION_ISSUER));
    }

    @Test
    void isRevoked_chainCompletionUnreachable_isACommunicationFailureNotAForgedList() throws Exception {
        // ES-01: an unreachable AIA server keeps the result of an unreachable list
        KeyPair key = newEcKeyPair();
        stubHttpOk(signedList(ATTESTATION_ISSUER, selfSigned(key, HOLDER), key));
        FailedCommunicationException unreachable = new FailedCommunicationException("AIA unreachable");
        when(aiaResolver.completeChain(anyList())).thenThrow(unreachable);

        var ex = assertThrows(FailedCommunicationException.class,
                () -> verifier.isRevoked(URL, "3", "revocation", ATTESTATION_ISSUER));

        assertSame(unreachable, ex);
    }

    // --- helpers ---

    @SuppressWarnings("unchecked")
    private void stubHttpOk(String body) throws Exception {
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(200);
        when(response.body()).thenReturn(body);
        when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(response);
    }

    private static String signedList(String listIssuer, X509Certificate certificate, KeyPair signingKey)
            throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .claim("issuer", listIssuer)
                .claim("credentialSubject", Map.of(
                        "type", "BitstringStatusList",
                        "statusPurpose", "revocation",
                        "encodedList", encodedList(NOTHING_REVOKED)))
                .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256)
                .x509CertChain(List.of(Base64.encode(certificate.getEncoded()))).build(), claims);
        jwt.sign(new ECDSASigner((ECPrivateKey) signingKey.getPrivate()));
        return jwt.serialize();
    }

    private static String encodedList(byte[] raw) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(out)) {
            gzip.write(raw);
        }
        return "u" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(out.toByteArray());
    }

    private static KeyPair newEcKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private static X509Certificate selfSigned(KeyPair pair, String organizationIdentifier) throws Exception {
        X500Principal subject = new X500Principal(organizationIdentifier == null
                ? "CN=status-list-issuer"
                : "CN=status-list-issuer, O=Test, OID.2.5.4.97=" + organizationIdentifier);
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithECDSA").setProvider("BC")
                .build(pair.getPrivate());
        var builder = new JcaX509v3CertificateBuilder(subject, BigInteger.valueOf(System.nanoTime()),
                new Date(System.currentTimeMillis() - 60_000), new Date(System.currentTimeMillis() + 3_600_000),
                subject, pair.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer));
    }
}
