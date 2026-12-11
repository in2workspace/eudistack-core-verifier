package es.in2.vcverifier.verifier.domain.service;

import com.fasterxml.jackson.databind.JsonNode;

import java.security.interfaces.ECPublicKey;
import java.util.List;

public interface VpService {
    void verifyVerifiablePresentation(String verifiablePresentation);
    void verifyVerifiablePresentation(String verifiablePresentation, boolean requireCnfBinding);
    ECPublicKey extractHolderKey(String verifiablePresentation);
    Object extractCredentialFromVerifiablePresentation(String verifiablePresentation);
    JsonNode extractCredentialFromVerifiablePresentationAsJsonNode(String verifiablePresentation);
    public List<String> extractContextFromJson(JsonNode verifiableCredential);
}
