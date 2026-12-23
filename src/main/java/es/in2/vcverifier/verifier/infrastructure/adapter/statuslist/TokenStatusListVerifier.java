package es.in2.vcverifier.verifier.infrastructure.adapter.statuslist;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import es.in2.vcverifier.shared.crypto.DIDService;
import es.in2.vcverifier.shared.domain.exception.FailedCommunicationException;
import es.in2.vcverifier.shared.domain.util.SafeUrlValidator;
import es.in2.vcverifier.verifier.domain.exception.CredentialException;
import es.in2.vcverifier.verifier.domain.exception.StatusListCredentialException;
import es.in2.vcverifier.verifier.domain.model.TokenStatusListData;
import es.in2.vcverifier.verifier.domain.service.CredentialStatusVerifier;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.springframework.stereotype.Component;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.zip.GZIPInputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

/**
 * Verifies credential revocation using Token Status List (draft-ietf-oauth-status-list).
 * Used for SD-JWT credentials with status.status_list references.
 *
 * Token Status List JWT format:
 * - Header typ: "statuslist+jwt"
 * - Payload: { "status_list": { "bits": 1, "lst": "<base64url(zlib-deflate(bitstring))>" } }
 * - No multibase prefix on lst (unlike BitstringStatusList)
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class TokenStatusListVerifier implements CredentialStatusVerifier {

    private static final String SUPPORTED_TYPE = "TokenStatusListEntry";
    private static final String DID_ELSI_PREFIX = "did:elsi:";
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(30);

    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final SafeUrlValidator safeUrlValidator;
    private final DIDService didService;

    @Override
    public boolean supports(String credentialStatusType) {
        return SUPPORTED_TYPE.equals(credentialStatusType);
    }

    @Override
    public boolean isRevoked(String statusListUrl, String statusIndex, String expectedPurpose,
                             String attestationIssuer) {
        log.info("Checking credential revocation in token status list - URL: {}, Index: {}",
                statusListUrl, statusIndex);

        final int index = parseAndValidateIndex(statusIndex);

        final String jwtString = fetchTokenStatusListJwt(statusListUrl);
        log.debug("Token Status List JWT fetched successfully");

        final TokenStatusListData statusData = parseTokenStatusList(jwtString, attestationIssuer);
        log.debug("Token Status List parsed. bitsPerEntry: {}", statusData.bitsPerEntry());

        final int totalEntries = (statusData.rawBytes().length * 8) / statusData.bitsPerEntry();
        if (index >= totalEntries) {
            throw new CredentialException(
                    "statusListIndex out of range. totalEntries=" + totalEntries + ", index=" + index
            );
        }

        final boolean isRevoked = isStatusSet(statusData.rawBytes(), index, statusData.bitsPerEntry());

        log.info("Token Status List revocation check completed. Index: {}, IsRevoked: {}", index, isRevoked);

        return isRevoked;
    }

    TokenStatusListData parseTokenStatusList(String jwtString, String attestationIssuer) {
        try {
            SignedJWT signedJwt = SignedJWT.parse(jwtString);

            // SEC-S5: Verify Token Status List JWT signature before trusting its content,
            // and that the issuer of the attestation is the one who signed it (EUD-401).
            verifyStatusListSignature(signedJwt, attestationIssuer);

            JsonNode claimsNode = objectMapper.valueToTree(
                    signedJwt.getJWTClaimsSet().toJSONObject()
            );

            JsonNode statusListNode = claimsNode.get("status_list");
            if (statusListNode == null || statusListNode.isNull() || !statusListNode.isObject()) {
                throw new StatusListCredentialException("Missing or invalid 'status_list' in Token Status List JWT");
            }

            JsonNode bitsNode = statusListNode.get("bits");
            if (bitsNode == null || !bitsNode.isNumber()) {
                throw new StatusListCredentialException("Missing or invalid 'bits' in status_list");
            }
            int bits = bitsNode.intValue();

            JsonNode lstNode = statusListNode.get("lst");
            if (lstNode == null || !lstNode.isTextual() || lstNode.asText().isBlank()) {
                throw new StatusListCredentialException("Missing or invalid 'lst' in status_list");
            }

            byte[] rawBytes = decodeLst(lstNode.asText());

            String issuer = signedJwt.getJWTClaimsSet().getIssuer();

            return new TokenStatusListData(issuer, bits, rawBytes);

        } catch (ParseException e) {
            throw new StatusListCredentialException("Error parsing Token Status List JWT", e);
        }
    }

    /**
     * SEC-S5: Verifies the Token Status List JWT signature using issuer DID or x5c certificate.
     *
     * <p>EUD-401: the list is accepted only when the issuer of the attestation signed it. With x5c,
     * the signing certificate must have the attestation issuer's {@code organizationIdentifier}
     * (another certificate of the same holder is fine: rotation, single-use QTSP certificates).
     * Without x5c, the DID of the list's {@code iss} must be the attestation's issuer. Its chain is
     * not validated here: that is left to the trust validation service (EUD-264).
     */
    private void verifyStatusListSignature(SignedJWT signedJwt, String attestationIssuer) {
        try {
            if (attestationIssuer == null || attestationIssuer.isBlank()) {
                throw new StatusListCredentialException(
                        "Cannot bind the Token Status List to the attestation: the attestation has no issuer");
            }
            String issuer = signedJwt.getJWTClaimsSet().getIssuer();

            // Try x5c header first (certificate chain)
            var x5c = signedJwt.getHeader().getX509CertChain();
            if (x5c != null && !x5c.isEmpty()) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                byte[] certBytes = x5c.get(0).decode();
                X509Certificate cert = (X509Certificate) cf.generateCertificate(
                        new ByteArrayInputStream(certBytes));
                requireAttestationIssuerCertificate(cert, attestationIssuer);
                PublicKey publicKey = cert.getPublicKey();
                JWSVerifier verifier = buildStatusListVerifier(publicKey);
                if (!signedJwt.verify(verifier)) {
                    throw new StatusListCredentialException("Token Status List JWT signature verification failed (x5c)");
                }
                log.debug("Token Status List JWT signature verified via x5c");
                return;
            }

            // Try DID-based key resolution
            if (issuer != null && issuer.startsWith("did:")) {
                if (!issuer.equals(attestationIssuer)) {
                    throw new StatusListCredentialException(
                            "Token Status List is not signed by the issuer of the attestation (DID: " + issuer + ")");
                }
                PublicKey publicKey = didService.resolvePublicKeyFromDid(issuer);
                JWSVerifier verifier = buildStatusListVerifier(publicKey);
                if (!signedJwt.verify(verifier)) {
                    throw new StatusListCredentialException("Token Status List JWT signature verification failed (DID: " + issuer + ")");
                }
                log.debug("Token Status List JWT signature verified via DID: {}", issuer);
                return;
            }

            throw new StatusListCredentialException(
                    "Cannot verify Token Status List JWT signature: no x5c header and no DID issuer found");

        } catch (StatusListCredentialException e) {
            throw e;
        } catch (Exception e) {
            throw new StatusListCredentialException("Token Status List JWT signature verification error: " + e.getMessage(), e);
        }
    }

    private static void requireAttestationIssuerCertificate(X509Certificate certificate, String attestationIssuer) {
        String expected = attestationIssuer.startsWith(DID_ELSI_PREFIX)
                ? attestationIssuer.substring(DID_ELSI_PREFIX.length())
                : attestationIssuer;
        String holder = organizationIdentifier(certificate);
        if (!Objects.equals(expected, holder)) {
            throw new StatusListCredentialException(
                    "Token Status List is not signed by the issuer of the attestation: its certificate (x5c) "
                            + "belongs to " + holder);
        }
    }

    /**
     * The holder of the certificate: the one {@code organizationIdentifier} (OID 2.5.4.97) of its
     * subject. Every attribute of every RDN is read, so a multi-valued RDN
     * ({@code O=X+organizationIdentifier=Y}) cannot hand over another attribute; a subject with
     * none, or with more than one, has no holder to bind the list to.
     */
    private static String organizationIdentifier(X509Certificate certificate) {
        X500Name subject = X500Name.getInstance(certificate.getSubjectX500Principal().getEncoded());
        List<ASN1Encodable> values = Arrays.stream(subject.getRDNs())
                .flatMap(rdn -> Arrays.stream(rdn.getTypesAndValues()))
                .filter(typeAndValue -> BCStyle.ORGANIZATION_IDENTIFIER.equals(typeAndValue.getType()))
                .map(AttributeTypeAndValue::getValue)
                .toList();
        if (values.size() != 1) {
            throw new StatusListCredentialException(
                    "Token Status List is not signed by the issuer of the attestation: its certificate (x5c) has "
                            + (values.isEmpty() ? "no organizationIdentifier" : "more than one organizationIdentifier"));
        }
        ASN1Encodable value = values.get(0);
        return value instanceof ASN1String text ? text.getString() : value.toString();
    }

    // JAdES QTSPs include critical extensions (e.g. "sigT") in the protected header.
    // Declaring them as deferred lets Nimbus proceed with cryptographic verification
    // without rejecting the JWT due to unrecognized crit params (RFC 7515 §4.1.11).
    private static final Set<String> JADES_DEFERRED_CRIT = Set.of(
            "sigT", "sigD", "sigPId", "sigPSp", "tstVd", "etsiU"
    );

    private JWSVerifier buildStatusListVerifier(PublicKey publicKey) throws Exception {
        if (publicKey instanceof ECPublicKey ecKey) {
            return new ECDSAVerifier(ecKey, JADES_DEFERRED_CRIT);
        }
        if (publicKey instanceof RSAPublicKey rsaKey) {
            return new RSASSAVerifier(rsaKey, JADES_DEFERRED_CRIT);
        }
        throw new StatusListCredentialException(
                "Token Status List JWT uses unsupported key type: " + publicKey.getAlgorithm());
    }

    /**
     * Checks whether the status value at the given index is non-zero.
     * For 1-bit entries: 1 = revoked, 0 = valid.
     * For multi-bit entries: any non-zero value = revoked/suspended.
     */
    boolean isStatusSet(byte[] rawBytes, int index, int bitsPerEntry) {
        if (rawBytes == null) {
            throw new StatusListCredentialException("rawBytes cannot be null");
        }
        if (index < 0) {
            throw new StatusListCredentialException("index must be >= 0");
        }

        int bitOffset = index * bitsPerEntry;
        int value = 0;

        for (int i = 0; i < bitsPerEntry; i++) {
            int currentBitIndex = bitOffset + i;
            int byteIndex = currentBitIndex / 8;
            int bitInByte = 7 - (currentBitIndex % 8);

            if (byteIndex >= rawBytes.length) {
                throw new StatusListCredentialException(
                        "Bit index out of range. byteIndex=" + byteIndex + ", rawBytesLength=" + rawBytes.length
                );
            }

            int bit = (rawBytes[byteIndex] >> bitInByte) & 1;
            value = (value << 1) | bit;
        }

        return value != 0;
    }

    /**
     * Decodes the lst field: base64url → decompress → raw bytes.
     * No multibase prefix (unlike BitstringStatusList encodedList).
     */
    byte[] decodeLst(String lst) {
        final byte[] compressed;
        try {
            compressed = Base64.getUrlDecoder().decode(lst.trim());
        } catch (IllegalArgumentException e) {
            throw new StatusListCredentialException("lst is not valid base64url: " + e.getMessage());
        }
        return decompressLst(compressed);
    }

    private static final int GZIP_MAGIC_BYTE_0 = 0x1F;
    private static final int GZIP_MAGIC_BYTE_1 = 0x8B;

    /**
     * draft-ietf-oauth-status-list §4.1 mandates DEFLATE (RFC 1951) in the ZLIB (RFC 1950)
     * data format — a 2-byte header plus an Adler-32 trailer around the deflate stream.
     * Two non-conformant encodings are accepted as fallbacks so that lists produced before
     * issuers converged on the spec framing stay readable:
     * GZIP (RFC 1952, detected by its magic bytes) and header-less raw DEFLATE.
     */
    private byte[] decompressLst(byte[] input) {
        if (isGzip(input)) {
            log.warn("Token Status List lst is GZIP-framed; draft-ietf-oauth-status-list §4.1 requires zlib DEFLATE");
            return inflate(input, true, false);
        }
        try {
            return inflate(input, false, false);
        } catch (StatusListCredentialException e) {
            log.warn("Token Status List lst is not zlib-framed; retrying as raw DEFLATE");
            return inflate(input, false, true);
        }
    }

    private boolean isGzip(byte[] input) {
        return input.length >= 2
                && (input[0] & 0xFF) == GZIP_MAGIC_BYTE_0
                && (input[1] & 0xFF) == GZIP_MAGIC_BYTE_1;
    }

    private byte[] inflate(byte[] input, boolean gzip, boolean rawDeflate) {
        try (ByteArrayInputStream bais = new ByteArrayInputStream(input);
             InputStream decompressor = gzip
                     ? new GZIPInputStream(bais)
                     : new InflaterInputStream(bais, new Inflater(rawDeflate));
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {

            byte[] buffer = new byte[8 * 1024];
            int read;
            while ((read = decompressor.read(buffer)) != -1) {
                baos.write(buffer, 0, read);
            }
            return baos.toByteArray();
        } catch (IOException e) {
            throw new StatusListCredentialException("Failed to decompress Token Status List content", e);
        }
    }

    private int parseAndValidateIndex(String statusIndex) {
        final int index;
        try {
            index = Integer.parseInt(statusIndex);
        } catch (NumberFormatException e) {
            throw new CredentialException(
                    "statusListIndex " + statusIndex + " is not a valid integer: " + e.getMessage()
            );
        }
        if (index < 0) {
            throw new CredentialException("statusListIndex must be >= 0, but was: " + statusIndex);
        }
        return index;
    }

    private String fetchTokenStatusListJwt(String statusListUrl) {
        // SEC-14: SSRF protection — validate URL before outbound request
        safeUrlValidator.validate(statusListUrl);
        final HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(statusListUrl))
                .header("Accept", "application/statuslist+jwt")
                .timeout(REQUEST_TIMEOUT)
                .GET()
                .build();

        final HttpResponse<String> response;
        try {
            response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new FailedCommunicationException(
                    "Interrupted while fetching Token Status List from: " + statusListUrl + ". " + e
            );
        } catch (IOException e) {
            throw new FailedCommunicationException(
                    "Error fetching Token Status List from: " + statusListUrl + ". " + e
            );
        }

        if (response.statusCode() == 404) {
            throw new FailedCommunicationException(
                    "Token Status List not found at: " + statusListUrl
            );
        }

        if (response.statusCode() != 200) {
            throw new FailedCommunicationException(
                    "Failed to fetch Token Status List. Status code: " + response.statusCode()
                            + ", URL: " + statusListUrl
            );
        }

        return response.body();
    }
}
