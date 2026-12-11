package es.in2.vcverifier.shared.crypto;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.in2.vcverifier.shared.crypto.CryptoComponent;
import es.in2.vcverifier.shared.domain.exception.JWTClaimMissingException;
import es.in2.vcverifier.shared.domain.exception.JWTCreationException;
import es.in2.vcverifier.shared.domain.exception.JWTParsingException;
import es.in2.vcverifier.shared.domain.exception.JWTVerificationException;
import es.in2.vcverifier.shared.crypto.JWTService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.text.ParseException;
import java.util.Map;

import static es.in2.vcverifier.shared.domain.util.Constants.OID4VP_TYPE;

@Slf4j
@Service
@RequiredArgsConstructor
public class JWTServiceImpl implements JWTService {

    private final CryptoComponent cryptoComponent;
    private final ObjectMapper objectMapper;

    @Override
    public String issueJWT(String payload) {
        log.info("Starting standard JWT generation");
        return generateJWTInternal(payload,JOSEObjectType.JWT);
    }

    private JWTClaimsSet convertPayloadToJWTClaimsSet(String payload) {
        try {
            JsonNode jsonNode = objectMapper.readTree(payload);
            Map<String, Object> claimsMap = objectMapper.convertValue(jsonNode, new TypeReference<>() {
            });
            JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder();
            for (Map.Entry<String, Object> entry : claimsMap.entrySet()) {
                builder.claim(entry.getKey(), entry.getValue());
            }
            return builder.build();
        } catch (JsonProcessingException e) {
            log.error("Error while parsing the JWT payload", e);
            throw new JWTCreationException("Error while parsing the JWT payload");
        }

    }

    @Override
    public void verifyJWTWithECKey(String jwt, PublicKey publicKey) {
        try {
            // Ensure the provided key is of the correct type
            if (!(publicKey instanceof ECPublicKey)) {
                throw new IllegalArgumentException("Invalid key type for EC verification");
            }

            // Parse the JWT
            SignedJWT signedJWT = SignedJWT.parse(jwt);

            // Create the EC verifier
            JWSVerifier verifier = new ECDSAVerifier((ECPublicKey) publicKey);

            // Verify the signature
            if (!signedJWT.verify(verifier)) {
                throw new JWTVerificationException("Invalid JWT signature for EC key");
            }

        } catch (Exception e) {
            log.error("Exception during JWT signature verification with EC key", e);
            throw new JWTVerificationException("JWT signature verification failed due to unexpected error: " + e);
        }
    }

    @Override
    public SignedJWT parseJWT(String jwt) {
        try {
            return SignedJWT.parse(jwt);
        } catch (ParseException e) {
            log.error("Error parsing JWT: {}", e.getMessage());
            throw new JWTParsingException("Error parsing JWT");
        }
    }

    @Override
    public Payload extractPayloadFromSignedJWT(SignedJWT signedJWT) {
        return signedJWT.getPayload();
    }

    @Override
    public String extractClaimFromPayload(Payload payload, String claimName) {
        String claimValue = (String) payload.toJSONObject().get(claimName);
        if (claimValue == null || claimValue.trim().isEmpty()) {
            log.error("JWTServiceImpl -- extractClaimFromPayload -- Claim '{}' is missing or empty in the JWT payload", claimName);
            throw new JWTClaimMissingException(String.format("The '%s' claim is missing or empty in the JWT payload.", claimName));
        }
        return claimValue;
    }

    @Override
    public long extractExpirationFromPayload(Payload payload) {
        log.info("Retrieving expiration ('exp') from JWT payload");
        Long exp = (Long) payload.toJSONObject().get("exp");
        if (exp == null || exp <= 0) {
            log.error("JWTServiceImpl -- extractExpirationFromPayload -- Expiration claim ('exp') is missing or invalid in the JWT payload");
            throw new JWTClaimMissingException("The 'exp' (expiration) claim is missing or invalid in the JWT payload.");
        }
        log.debug("JWTServiceImpl -- extractExpirationFromPayload -- Expiration claim ('exp') retrieved successfully: {}", exp);
        return exp;
    }

    @Override
    public long extractIssuedAtFromPayload(Payload payload) {
        Object iat = payload.toJSONObject().get("iat");
        if (!(iat instanceof Number number) || number.longValue() <= 0) {
            log.error("JWTServiceImpl -- extractIssuedAtFromPayload -- Issued-at claim ('iat') is missing or invalid in the JWT payload");
            throw new JWTClaimMissingException("The 'iat' (issued at) claim is missing or invalid in the JWT payload.");
        }
        return number.longValue();
    }

    @Override
    public Object extractVCFromPayload(Payload payload) {
        Map<String, Object> claims = payload.toJSONObject();
        Object vcClaim = claims.get("vc");
        if (vcClaim != null) {
            log.debug("Detected VCDM v1.1 credential (vc wrapper present)");
            return vcClaim;
        }
        log.debug("Detected VCDM v2.0 credential (no vc wrapper, credential IS the payload)");
        return claims;
    }

    @Override
    public String issueJWTwithOI4VPType(String payload) {
        return issueJWTwithType(payload, OID4VP_TYPE);
    }

    @Override
    public String issueJWTwithType(String payload, String type) {
        log.info("Starting JWT generation with typ={}", type);
        return generateJWTInternal(payload, new JOSEObjectType(type));
    }

    private String generateJWTInternal(String payload, JOSEObjectType type) {
        try {
            log.info("Starting JWT generation process");

            // Get ECKey
            ECKey ecJWK = cryptoComponent.getECKey();
            log.debug("JWTServiceImpl -- generateJWT -- ECKey obtained for signing: {}", ecJWK.getKeyID());

            // Set Header — include x5c if certificate chain is available
            JWSHeader.Builder headerBuilder = new JWSHeader.Builder(JWSAlgorithm.ES256)
                    .keyID(ecJWK.getKeyID())
                    .type(type);
            if (ecJWK.getX509CertChain() != null && !ecJWK.getX509CertChain().isEmpty()) {
                headerBuilder.x509CertChain(ecJWK.getX509CertChain());
            }
            JWSHeader jwsHeader = headerBuilder.build();
            log.debug("JWTServiceImpl -- generateJWT -- JWT header set with algorithm: {}", JWSAlgorithm.ES256);

            // Set Payload
            JWTClaimsSet claimsSet = convertPayloadToJWTClaimsSet(payload);
            log.debug("JWTServiceImpl -- generateJWT -- JWT claims set created successfully");

            // Create JWT for ES256R algorithm
            SignedJWT jwt = new SignedJWT(jwsHeader, claimsSet);
            // Sign with a private EC key
            JWSSigner signer = new ECDSASigner(ecJWK);
            jwt.sign(signer);
            log.info("JWT generated and signed successfully");
            return jwt.serialize();
        } catch (JOSEException e) {
            log.error("JWTServiceImpl -- generateJWT -- Error during JWT creation", e);
            throw new JWTCreationException("Error creating JWT");
        }
    }
}
