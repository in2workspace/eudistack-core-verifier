package es.in2.vcverifier.oauth2.domain.model;

/**
 * OID4VP 1.0 same-device request of a login: the random {@code state} the wallet answers with
 * ({@code alias}) maps back to the login it belongs to. Both the QR request and the same-device
 * request resolve to the same login, so whichever the wallet answers first consumes it.
 *
 * @param loginState the OAuth2 {@code state} of the login (key of the pending login and of its SSE channel)
 */
public record SameDeviceLogin(String loginState) {
}
