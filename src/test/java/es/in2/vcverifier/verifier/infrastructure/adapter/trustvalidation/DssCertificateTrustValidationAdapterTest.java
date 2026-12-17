package es.in2.vcverifier.verifier.infrastructure.adapter.trustvalidation;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import es.in2.vcverifier.shared.domain.model.AssuranceLevel;
import es.in2.vcverifier.verifier.domain.model.CertificateLoginReason;
import es.in2.vcverifier.verifier.domain.model.CertificateAddress;
import es.in2.vcverifier.verifier.domain.model.CertificateKind;
import es.in2.vcverifier.verifier.domain.model.CertificateTrust;
import es.in2.vcverifier.verifier.infrastructure.config.CertificatePolicyProperties;
import es.in2.vcverifier.verifier.infrastructure.config.NotifiedEidProperties;
import es.in2.vcverifier.verifier.infrastructure.config.TrustValidationProperties;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class DssCertificateTrustValidationAdapterTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Instant NOW = Instant.parse("2026-10-22T12:00:00Z");
    private static final String PASSED_WITH_QSCD = passed("QC for eSig with QSCD");
    private static final String CORPORATE = "1.3.6.1.4.1.13177.10.1.2.2";
    private static final String SPANISH_REPRESENTATIVE = "2.16.724.1.3.5.8";
    private static final CertificatePolicyProperties LISTS = new CertificatePolicyProperties(
            List.of(SPANISH_REPRESENTATIVE), List.of("1.3.6.1.4.1.13177.10.1.2"));
    private static final String POLICE = "VATES-S2816015H";
    private static final String IDENTITY_CARD_AUTHENTICATION = "2.16.724.1.2.2.2.4";
    private static final NotifiedEidProperties NOTIFIED_EID = new NotifiedEidProperties(List.of(
            new NotifiedEidProperties.NotifiedEid("dnie", List.of(IDENTITY_CARD_AUTHENTICATION), List.of(POLICE),
                    AssuranceLevel.SUBSTANTIAL, List.of("hwk"))));

    private HttpServer server;
    private final AtomicReference<String> receivedBody = new AtomicReference<>();
    private volatile int status = 200;
    private volatile String responseBody = PASSED_WITH_QSCD;
    private volatile boolean answerLate;
    private volatile boolean trickleBody;
    private final CountDownLatch releaseLateAnswer = new CountDownLatch(1);

    @BeforeEach
    void startDss() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/dss" + DssCertificateTrustValidationAdapter.VALIDATE_CERTIFICATE_PATH, exchange -> {
            receivedBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            if (answerLate) {
                try {
                    releaseLateAnswer.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException _) {
                    Thread.currentThread().interrupt();
                }
            }
            byte[] body = responseBody.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            if (trickleBody) {
                exchange.sendResponseHeaders(status, 0);
                exchange.getResponseBody().write(body, 0, body.length / 2);
                exchange.getResponseBody().flush();
                try {
                    releaseLateAnswer.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException _) {
                    Thread.currentThread().interrupt();
                }
                exchange.getResponseBody().write(body, body.length / 2, body.length - body.length / 2);
            } else {
                exchange.sendResponseHeaders(status, body.length);
                exchange.getResponseBody().write(body);
            }
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stopDss() {
        releaseLateAnswer.countDown();
        server.stop(0);
    }

    @Test
    void validate_sendsTheCertificateAndItsChainAndTranslatesTheReport() throws Exception {
        X509Certificate certificate = certificate(false);
        X509Certificate issuer = certificate(false);

        CertificateTrust trust = adapter(Duration.ofSeconds(5)).validate(certificate, List.of(issuer), CertificateAddress.MAIN);

        assertThat(trust).isEqualTo(new CertificateTrust.Trusted(AssuranceLevel.HIGH, List.of("hwk"), CertificateKind.PERSONAL));
        JsonNode request = MAPPER.readTree(receivedBody.get());
        assertThat(request.at("/certificate/encodedCertificate").asText())
                .isEqualTo(Base64.getEncoder().encodeToString(certificate.getEncoded()));
        assertThat(request.at("/certificateChain/0/encodedCertificate").asText())
                .isEqualTo(Base64.getEncoder().encodeToString(issuer.getEncoded()));
        assertThat(request.path("tokenExtractionStrategy").asText()).isEqualTo("NONE");
    }

    @ParameterizedTest
    @CsvSource({"QC for eSig with QSCD, HIGH, hwk", "QC for eSig, SUBSTANTIAL, swk"})
    void validate_entityLinkedSignatureWithAnAcceptedPolicy_isTrustedWithItsLevel(
            String qualification, AssuranceLevel level, String method) throws Exception {
        responseBody = passed(qualification);

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(true, CORPORATE), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Trusted(level, List.of(method), CertificateKind.ENTITY_LINKED));
    }

    @Test
    void validate_representativePolicy_isRejectedAsRepresentative() throws Exception {
        responseBody = passed("QC for eSig");

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(true, SPANISH_REPRESENTATIVE), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_REPRESENTATIVE));
    }

    @Test
    void validate_entityLinkedWithoutAnAcceptedPolicy_isRejectedAsRepresentative() throws Exception {
        responseBody = passed("QC for eSig");

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(true), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_REPRESENTATIVE));
    }

    @Test
    void validate_entityLinkedWithMalformedPolicies_isRejectedAsRepresentative() throws Exception {
        responseBody = passed("QC for eSig");

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificateWithMalformedPolicies(true), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_REPRESENTATIVE));
    }

    @Test
    void validate_personWithMalformedPolicies_isRejectedAsRepresentative() throws Exception {
        responseBody = passed("QC for eSig");

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificateWithMalformedPolicies(false), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_REPRESENTATIVE));
    }

    @Test
    void validate_sealWithMalformedPolicies_isNotANaturalPerson() throws Exception {
        responseBody = passed("QC for eSeal");

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificateWithMalformedPolicies(true), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_NOT_NATURAL_PERSON));
    }

    @Test
    void validate_sealWithOrganizationIdentifier_isNotANaturalPerson() throws Exception {
        responseBody = passed("QC for eSeal with QSCD");

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(true, SPANISH_REPRESENTATIVE), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_NOT_NATURAL_PERSON));
    }

    @Test
    void validate_notQualifiedWithAnAcceptedPolicy_isNotQualified() throws Exception {
        responseBody = passed("N/A");

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(true, CORPORATE), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_NOT_QUALIFIED));
    }

    @Test
    void validate_errorResponse_isUnavailable() throws Exception {
        status = 500;
        responseBody = "{}";

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(false), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.VALIDATION_UNAVAILABLE));
    }

    @Test
    void validate_unreadableResponse_isUnavailable() throws Exception {
        responseBody = "not json";

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(false), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.VALIDATION_UNAVAILABLE));
    }

    @Test
    void validate_noAnswerWithinTheTimeout_isUnavailable() throws Exception {
        answerLate = true;

        assertThat(adapter(Duration.ofMillis(200)).validate(certificate(false), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.VALIDATION_UNAVAILABLE));
    }

    @Test
    void validate_bodyStillArrivingWhenTheTimeoutEnds_isUnavailableWithinTheTimeout() throws Exception {
        trickleBody = true;
        X509Certificate certificate = certificate(false);
        long start = System.nanoTime();

        CertificateTrust trust = adapter(Duration.ofMillis(300)).validate(certificate, List.of(), CertificateAddress.MAIN);

        assertThat(trust).isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.VALIDATION_UNAVAILABLE));
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(3));
    }

    @Test
    void validate_responseLargerThanTheLimit_isUnavailable() throws Exception {
        responseBody = PASSED_WITH_QSCD + " ".repeat(DssCertificateTrustValidationAdapter.MAX_RESPONSE_BYTES);

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(false), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.VALIDATION_UNAVAILABLE));
    }

    @Test
    void validate_serviceNotReachable_isUnavailable() throws Exception {
        server.stop(0);

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(false), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.VALIDATION_UNAVAILABLE));
    }

    @Test
    void validate_withoutConfiguredUrl_isUnavailableWithoutCallingTheService() throws Exception {
        DssCertificateTrustValidationAdapter adapter = new DssCertificateTrustValidationAdapter(
                HttpClient.newHttpClient(), MAPPER, new TrustValidationProperties(" ", null, null), LISTS,
                NOTIFIED_EID, Clock.fixed(NOW, ZoneOffset.UTC));

        assertThat(adapter.validate(certificate(false), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.VALIDATION_UNAVAILABLE));
        assertThat(receivedBody.get()).isNull();
    }

    private DssCertificateTrustValidationAdapter adapter(Duration timeout) {
        String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/dss/";
        return new DssCertificateTrustValidationAdapter(HttpClient.newHttpClient(), MAPPER,
                new TrustValidationProperties(url, timeout, null), LISTS, NOTIFIED_EID, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @Test
    void validate_unqualifiedIdentityCardAuthenticationOfThePolice_isTrustedWithTheLevelOfTheScheme() throws Exception {
        responseBody = passedWithAnchor("Cert for unknown type", POLICE);

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(false, IDENTITY_CARD_AUTHENTICATION), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Trusted(AssuranceLevel.SUBSTANTIAL, List.of("hwk"), CertificateKind.DNIE));
    }

    @Test
    void validate_unqualifiedPolicySubBranchOfTheScheme_isTrusted() throws Exception {
        responseBody = passedWithAnchor("Cert for unknown type", POLICE);

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(false, IDENTITY_CARD_AUTHENTICATION + ".1"), List.of(), CertificateAddress.MAIN))
                .isInstanceOf(CertificateTrust.Trusted.class);
    }

    @ParameterizedTest
    @CsvSource(value = {
            "VATES-Q0000000J, 2.16.724.1.2.2.2.4",
            "VATES-S2816015H, 2.16.724.1.2.2.2.3",
            "NULL, 2.16.724.1.2.2.2.4"
    }, nullValues = "NULL")
    void validate_unqualifiedOutsideTheScheme_isNotQualified(String provider, String policy) throws Exception {
        responseBody = provider == null ? passed("Cert for unknown type") : passedWithAnchor("Cert for unknown type", provider);

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(false, policy), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_NOT_QUALIFIED));
    }

    @Test
    void validate_unqualifiedIdentityCardAuthenticationWithAnEntity_isNotANaturalPerson() throws Exception {
        responseBody = passedWithAnchor("Cert for unknown type", POLICE);

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(true, IDENTITY_CARD_AUTHENTICATION), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_NOT_NATURAL_PERSON));
    }

    @Test
    void validate_unqualifiedWithoutReadablePolicies_isNotQualified() throws Exception {
        responseBody = passedWithAnchor("Cert for unknown type", POLICE);

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificateWithMalformedPolicies(false), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_NOT_QUALIFIED));
    }

    @Test
    void validate_failedWithTheSchemeData_isStillNotQualified() throws Exception {
        responseBody = """
                {"simpleCertificateReport":{"Certificate":{"Indication":"FAILED","SubIndication":"CHAIN_CONSTRAINTS_FAILURE",
                "qualificationAtValidation":"N/A","ChainItem":[{"trustAnchor":[{"trustServiceProviderRegistrationId":"%s"}]}]}},
                "diagnosticData":{"TrustedList":[{"LastLoading":"2026-10-22T11:00:00Z"}]}}
                """.formatted(POLICE);

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(false, IDENTITY_CARD_AUTHENTICATION), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_NOT_QUALIFIED));
    }

    @Test
    void validate_qualifiedSignatureOfThePolice_isTheIdentityCard() throws Exception {
        responseBody = passedWithAnchor("QC for eSig with QSCD", POLICE);

        assertThat(adapter(Duration.ofSeconds(5)).validate(certificate(false, "2.16.724.1.2.2.2.3"), List.of(), CertificateAddress.MAIN))
                .isEqualTo(new CertificateTrust.Trusted(AssuranceLevel.HIGH, List.of("hwk"), CertificateKind.DNIE));
    }

    private static String passedWithAnchor(String qualification, String provider) {
        return """
                {"simpleCertificateReport":{"Certificate":{"Indication":"PASSED","SubIndication":null,
                "qualificationAtValidation":"%s",
                "ChainItem":[{"trustAnchor":null},{"trustAnchor":[{"trustServiceProviderRegistrationId":"%s"}]}]}},
                "diagnosticData":{"TrustedList":[{"LastLoading":"2026-10-22T11:00:00Z"}]}}
                """.formatted(qualification, provider);
    }

    private static String passed(String qualification) {
        return """
                {"simpleCertificateReport":{"Certificate":{"Indication":"PASSED","SubIndication":null,
                "qualificationAtValidation":"%s"}},
                "diagnosticData":{"TrustedList":[{"LastLoading":"2026-10-22T11:00:00Z"}]}}
                """.formatted(qualification);
    }

    private static X509Certificate certificate(boolean withOrganizationIdentifier, String... policies)
            throws Exception {
        if (policies.length == 0) {
            return certificate(withOrganizationIdentifier, (ASN1Encodable) null);
        }
        return certificate(withOrganizationIdentifier, new CertificatePolicies(Arrays.stream(policies)
                .map(policy -> new PolicyInformation(new ASN1ObjectIdentifier(policy)))
                .toArray(PolicyInformation[]::new)));
    }

    private static X509Certificate certificateWithMalformedPolicies(boolean withOrganizationIdentifier)
            throws Exception {
        return certificate(withOrganizationIdentifier, new DERUTF8String("not a list of policies"));
    }

    private static X509Certificate certificate(boolean withOrganizationIdentifier, ASN1Encodable policies)
            throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair keyPair = generator.generateKeyPair();
        X500NameBuilder subject = new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.CN, "GARCIA FERNANDEZ JOSE ANTONIO")
                .addRDN(BCStyle.C, "ES");
        if (withOrganizationIdentifier) {
            subject.addRDN(new ASN1ObjectIdentifier("2.5.4.97"), "VATES-A15456585");
        }
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                subject.build(), BigInteger.ONE, Date.from(NOW.minusSeconds(3600)), Date.from(NOW.plusSeconds(3600)),
                subject.build(), keyPair.getPublic());
        if (policies != null) {
            builder.addExtension(Extension.certificatePolicies, false, policies);
        }
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate())));
    }
}
