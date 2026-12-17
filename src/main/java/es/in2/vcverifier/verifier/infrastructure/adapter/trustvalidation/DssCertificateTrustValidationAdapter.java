package es.in2.vcverifier.verifier.infrastructure.adapter.trustvalidation;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import es.in2.vcverifier.shared.domain.model.AssuranceLevel;
import es.in2.vcverifier.verifier.domain.model.CertificateAddress;
import es.in2.vcverifier.verifier.domain.model.CertificateKind;
import es.in2.vcverifier.verifier.domain.model.CertificateLoginReason;
import es.in2.vcverifier.verifier.domain.model.CertificateTrust;
import es.in2.vcverifier.verifier.domain.port.CertificateTrustValidationPort;
import es.in2.vcverifier.verifier.infrastructure.config.CertificatePolicyProperties;
import es.in2.vcverifier.verifier.infrastructure.config.NotifiedEidProperties;
import es.in2.vcverifier.verifier.infrastructure.config.TrustValidationProperties;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

@Slf4j
@Component
@RequiredArgsConstructor
public class DssCertificateTrustValidationAdapter implements CertificateTrustValidationPort {

    static final String VALIDATE_CERTIFICATE_PATH = "/services/rest/certificate-validation/validateCertificate";
    static final int MAX_RESPONSE_BYTES = 1024 * 1024;
    private static final ASN1ObjectIdentifier ORGANIZATION_IDENTIFIER = new ASN1ObjectIdentifier("2.5.4.97");

    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final TrustValidationProperties trustValidationProperties;
    private final CertificatePolicyProperties certificatePolicyProperties;
    private final NotifiedEidProperties notifiedEidProperties;
    private final Clock clock;

    @Override
    public CertificateTrust validate(X509Certificate certificate, List<X509Certificate> chain,
                                     CertificateAddress address) {
        String url = trustValidationProperties.url();
        if (url == null || url.isBlank()) {
            log.warn("event=trust_validation_not_configured");
            return new CertificateTrust.Rejected(CertificateLoginReason.VALIDATION_UNAVAILABLE);
        }
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(stripTrailingSlash(url) + VALIDATE_CERTIFICATE_PATH))
                    .timeout(trustValidationProperties.timeout())
                    .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                    .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE)
                    .POST(HttpRequest.BodyPublishers.ofString(requestBody(certificate, chain)))
                    .build();
            HttpResponse<String> response = send(request);
            if (response.statusCode() != 200) {
                log.warn("event=trust_validation_failed status={}", response.statusCode());
                return new CertificateTrust.Rejected(CertificateLoginReason.VALIDATION_UNAVAILABLE);
            }
            JsonNode reports = objectMapper.readTree(response.body());
            CertificateTrust qualification = DssReportTranslator.translate(reports,
                    clock.instant(), trustValidationProperties.maxListAge());
            Set<String> trustServiceProviders = DssReportTranslator.trustServiceProviders(reports);
            CertificateTrust trust = switch (qualification) {
                case CertificateTrust.Trusted trusted -> certificateType(trusted, certificate, trustServiceProviders);
                case CertificateTrust.Rejected(CertificateLoginReason reason)
                        when reason == CertificateLoginReason.CERTIFICATE_NOT_QUALIFIED && DssReportTranslator.passed(reports) ->
                        notifiedEid(certificate, trustServiceProviders);
                case CertificateTrust.Rejected _ -> qualification;
            };
            log.info("event=trust_validation_done certificate_address={} result={}",
                    address.name().toLowerCase(Locale.ROOT), describe(trust));
            return trust;
        } catch (InterruptedException _) {
            Thread.currentThread().interrupt();
            log.warn("event=trust_validation_interrupted");
            return new CertificateTrust.Rejected(CertificateLoginReason.VALIDATION_UNAVAILABLE);
        } catch (IOException | IllegalArgumentException | CertificateEncodingException e) {
            log.warn("event=trust_validation_failed error={}", e.getClass().getSimpleName());
            return new CertificateTrust.Rejected(CertificateLoginReason.VALIDATION_UNAVAILABLE);
        }
    }

    private HttpResponse<String> send(HttpRequest request) throws IOException, InterruptedException {
        CompletableFuture<HttpResponse<String>> exchange = httpClient.sendAsync(request, _ ->
                HttpResponse.BodySubscribers.mapping(new BoundedBodySubscriber(MAX_RESPONSE_BYTES),
                        bytes -> new String(bytes, StandardCharsets.UTF_8)));
        try {
            return exchange.get(trustValidationProperties.timeout().toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException _) {
            exchange.cancel(true);
            throw new HttpTimeoutException("Trust validation did not finish within the timeout");
        } catch (ExecutionException e) {
            throw e.getCause() instanceof IOException cause ? cause : new IOException(e.getCause());
        }
    }

    private String requestBody(X509Certificate certificate, List<X509Certificate> chain)
            throws CertificateEncodingException, IOException {
        ObjectNode body = objectMapper.createObjectNode();
        body.set("certificate", remoteCertificate(certificate));
        ArrayNode certificateChain = body.putArray("certificateChain");
        for (X509Certificate chainCertificate : chain) {
            certificateChain.add(remoteCertificate(chainCertificate));
        }
        body.put("tokenExtractionStrategy", "NONE");
        return objectMapper.writeValueAsString(body);
    }

    private ObjectNode remoteCertificate(X509Certificate certificate) throws CertificateEncodingException {
        return objectMapper.createObjectNode()
                .put("encodedCertificate", Base64.getEncoder().encodeToString(certificate.getEncoded()));
    }

    private static boolean hasOrganizationIdentifier(X509Certificate certificate) {
        X500Name subject = X500Name.getInstance(certificate.getSubjectX500Principal().getEncoded());
        return subject.getRDNs(ORGANIZATION_IDENTIFIER).length > 0;
    }

    private CertificateTrust certificateType(CertificateTrust.Trusted trusted, X509Certificate certificate,
                                             Set<String> trustServiceProviders) {
        Optional<List<String>> policies = policies(certificate);
        if (policies.isEmpty()) {
            log.warn("event=certificate_policies_unreadable");
            return new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_REPRESENTATIVE);
        }
        boolean linkedToEntity = hasOrganizationIdentifier(certificate);
        CertificateTrust trust = CertificateTypeRule.apply(trusted, linkedToEntity, policies.get(),
                certificatePolicyProperties);
        if (!(trust instanceof CertificateTrust.Trusted accepted)) {
            return trust;
        }
        if (linkedToEntity) {
            return accepted.withKind(CertificateKind.ENTITY_LINKED);
        }
        return NotifiedEidRule.issuedByAny(trustServiceProviders, notifiedEidProperties.notifiedEid())
                ? accepted.withKind(CertificateKind.DNIE)
                : accepted;
    }

    private CertificateTrust notifiedEid(X509Certificate certificate, Set<String> trustServiceProviders) {
        Optional<List<String>> policies = policies(certificate);
        if (policies.isEmpty()) {
            log.warn("event=certificate_policies_unreadable");
            return new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_NOT_QUALIFIED);
        }
        return NotifiedEidRule.apply(policies.get(), hasOrganizationIdentifier(certificate), trustServiceProviders,
                notifiedEidProperties.notifiedEid());
    }

    private static Optional<List<String>> policies(X509Certificate certificate) {
        byte[] extension = certificate.getExtensionValue(Extension.certificatePolicies.getId());
        if (extension == null) {
            return Optional.of(List.of());
        }
        try {
            CertificatePolicies policies = CertificatePolicies.getInstance(
                    ASN1OctetString.getInstance(extension).getOctets());
            return Optional.of(Arrays.stream(policies.getPolicyInformation())
                    .map(PolicyInformation::getPolicyIdentifier)
                    .map(ASN1ObjectIdentifier::getId)
                    .toList());
        } catch (IllegalArgumentException _) {
            return Optional.empty();
        }
    }

    private static String describe(CertificateTrust trust) {
        return switch (trust) {
            case CertificateTrust.Trusted(AssuranceLevel level, _, CertificateKind kind) ->
                    "trusted level=" + level.name() + " kind=" + kind.name();
            case CertificateTrust.Rejected(CertificateLoginReason reason) -> reason.value();
        };
    }

    private static String stripTrailingSlash(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }
}
