package es.in2.vcverifier.shared.crypto;

import java.util.List;

public record ClientCertificateHeaders(String albClientCert, String clientCert, List<String> clientCertChain) {

    public ClientCertificateHeaders {
        clientCertChain = clientCertChain == null ? List.of() : List.copyOf(clientCertChain);
    }
}
