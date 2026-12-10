package es.in2.vcverifier.oauth2.application.workflow;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import es.in2.vcverifier.oauth2.domain.exception.InvalidProofOfPossessionException;
import es.in2.vcverifier.oauth2.domain.service.ClientAssertionValidationService;
import es.in2.vcverifier.shared.crypto.CryptoComponent;
import es.in2.vcverifier.shared.crypto.JWTServiceImpl;
import es.in2.vcverifier.verifier.domain.model.dispatch.CredentialFormat;
import es.in2.vcverifier.verifier.domain.model.dispatch.DispatchDecision;
import es.in2.vcverifier.verifier.domain.model.dispatch.DispatchReason;
import es.in2.vcverifier.verifier.domain.model.validation.SchemaProfile;
import es.in2.vcverifier.verifier.domain.port.CredentialVerificationLoggerPort;
import es.in2.vcverifier.verifier.domain.service.CredentialSchemaDispatcher;
import es.in2.vcverifier.verifier.domain.service.SchemaProfileRegistry;
import es.in2.vcverifier.verifier.domain.service.VpService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ClientCredentialsProofOfPossessionTest {

    private static final String CLIENT_ID = "did:key:zMachineClient";
    private static final String CONFIG_ID = "learcredential.machine.w3c.3";
    private static final String VP_TOKEN = "header.vp-payload.signature";

    @Mock private CryptoComponent cryptoComponent;
    @Mock private ClientAssertionValidationService clientAssertionValidationService;
    @Mock private VpService vpService;
    @Mock private CredentialSchemaDispatcher credentialSchemaDispatcher;
    @Mock private SchemaProfileRegistry schemaProfileRegistry;
    @Mock private CredentialVerificationLoggerPort credentialVerificationLogger;

    private ClientCredentialsValidationWorkflow workflow;
    private ECKey holderKey;
    private ObjectNode machineCredential;

    @BeforeEach
    void setUp() throws Exception {
        ObjectMapper objectMapper = new ObjectMapper();
        workflow = new ClientCredentialsValidationWorkflow(new JWTServiceImpl(cryptoComponent, objectMapper),
                clientAssertionValidationService, vpService, credentialSchemaDispatcher, schemaProfileRegistry,
                credentialVerificationLogger);
        holderKey = new ECKeyGenerator(Curve.P_256).generate();
        machineCredential = objectMapper.createObjectNode();
        machineCredential.putArray("type").add("VerifiableCredential").add(CONFIG_ID);
    }

    @Test
    void clientAssertionSignedWithTheHolderKey_isAccepted() throws Exception {
        givenValidAttestationBoundTo(holderKey);

        String clientAssertion = clientAssertionSignedWith(holderKey);

        assertThat(workflow.validateClientCredentialsGrant(CLIENT_ID, clientAssertion)).isEqualTo(machineCredential);
        verify(credentialVerificationLogger).logVerifiedOk(CONFIG_ID);
    }

    @Test
    void clientAssertionSignedWithAnotherKey_isRejectedAsInvalidProofOfPossession() throws Exception {
        givenValidAttestationBoundTo(holderKey);
        ECKey copierKey = new ECKeyGenerator(Curve.P_256).generate();

        String clientAssertion = clientAssertionSignedWith(copierKey);

        assertThatThrownBy(() -> workflow.validateClientCredentialsGrant(CLIENT_ID, clientAssertion))
                .isInstanceOf(InvalidProofOfPossessionException.class);
        verify(credentialVerificationLogger).logVerifiedError(eq(CONFIG_ID), any());
        verify(credentialVerificationLogger, never()).logVerifiedOk(any());
    }

    @Test
    void clientAssertionWithATamperedSignature_isRejectedAsInvalidProofOfPossession() throws Exception {
        givenValidAttestationBoundTo(holderKey);
        String[] parts = clientAssertionSignedWith(holderKey).split("\\.");
        String otherSignature = clientAssertionSignedWith(holderKey).split("\\.")[2];

        String tampered = parts[0] + "." + parts[1] + "." + otherSignature;

        assertThatThrownBy(() -> workflow.validateClientCredentialsGrant(CLIENT_ID, tampered))
                .isInstanceOf(InvalidProofOfPossessionException.class);
        verify(credentialVerificationLogger, never()).logVerifiedOk(any());
    }

    private void givenValidAttestationBoundTo(ECKey key) throws Exception {
        when(vpService.extractCredentialFromVerifiablePresentationAsJsonNode(VP_TOKEN)).thenReturn(machineCredential);
        when(credentialSchemaDispatcher.dispatch(machineCredential)).thenReturn(
                DispatchDecision.permitted(CONFIG_ID, CredentialFormat.BUMPED_V2_0, DispatchReason.BY_TYPE));
        when(schemaProfileRegistry.findByConfigId(CONFIG_ID)).thenReturn(Optional.of(
                new SchemaProfile(CONFIG_ID, null, null, null, Set.of("client_credentials"), false, null, null)));
        when(clientAssertionValidationService.verifyClientAssertionJWTClaims(eq(CLIENT_ID), any())).thenReturn(true);
        when(vpService.extractHolderKey(VP_TOKEN)).thenReturn(key.toECPublicKey());
    }

    private String clientAssertionSignedWith(ECKey signingKey) throws Exception {
        Instant now = Instant.now();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(CLIENT_ID)
                .subject(CLIENT_ID)
                .audience("https://verifier.example.org")
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(120)))
                .jwtID(UUID.randomUUID().toString())
                .claim("vp_token", Base64.getEncoder().encodeToString(VP_TOKEN.getBytes(StandardCharsets.UTF_8)))
                .build();
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(JOSEObjectType.JWT)
                .jwk(signingKey.toPublicJWK())
                .build();
        SignedJWT jwt = new SignedJWT(header, claims);
        jwt.sign(new ECDSASigner(signingKey));
        return jwt.serialize();
    }
}
