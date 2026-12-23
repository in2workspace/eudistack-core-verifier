package es.in2.vcverifier.verifier.infrastructure.controller;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import es.in2.vcverifier.oauth2.infrastructure.adapter.SseEmitterStore;
import es.in2.vcverifier.shared.config.CacheStore;
import es.in2.vcverifier.shared.config.TenantDomainFilter;
import es.in2.vcverifier.shared.domain.exception.ResourceNotFoundException;
import es.in2.vcverifier.oauth2.domain.model.AuthorizationRequestJWT;
import es.in2.vcverifier.oauth2.domain.model.SameDeviceLogin;
import es.in2.vcverifier.sso.application.workflow.SsoLoginCompletionWorkflow;
import es.in2.vcverifier.sso.domain.exception.LoginCompletionUnavailableException;
import es.in2.vcverifier.sso.domain.model.SsoAuditEvent;
import es.in2.vcverifier.sso.domain.port.SsoAuditPort;
import es.in2.vcverifier.verifier.domain.model.AuthResponseResult;
import es.in2.vcverifier.verifier.domain.service.AuthorizationResponseProcessorService;
import es.in2.vcverifier.verifier.infrastructure.adapter.WalletErrorCodes;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

import static es.in2.vcverifier.shared.domain.util.Constants.STATE_MAX_LENGTH;
import static es.in2.vcverifier.shared.domain.util.LogSanitizer.sanitize;

@Slf4j
@RestController
@RequestMapping("/oid4vp")
@RequiredArgsConstructor
@Validated
@Tag(name = "OID4VP", description = "OpenID for Verifiable Presentations endpoints")
public class Oid4vpController {

    private final CacheStore<AuthorizationRequestJWT> cacheStoreForAuthorizationRequestJWT;
    private final AuthorizationResponseProcessorService authorizationResponseProcessorService;
    private final SsoLoginCompletionWorkflow ssoLoginCompletionWorkflow;
    private final CacheStore<SameDeviceLogin> cacheStoreForSameDeviceLogin;
    private final SseEmitterStore sseEmitterStore;
    private final SsoAuditPort ssoAuditPort;
    private final ObjectMapper objectMapper;

    @Operation(
            summary = "Retrieve authorization request JWT by id",
            description = "Returns the signed authorization request JWT for the given request id (QR code scan). "
                    + "The id is single use: the request object is removed when it is returned.")
    @ApiResponse(responseCode = "200", description = "Authorization request JWT",
            content = @Content(mediaType = "application/oauth-authz-req+jwt"))
    @ApiResponse(responseCode = "404", description = "Authorization request not found or expired")
    @GetMapping({"/r/{id}", "/auth-request/{id}"})
    @ResponseStatus(HttpStatus.OK)
    // SEC-F1: Input validation on path/request parameters. Next step: ensure proper error handling for invalid inputs.
    public String getAuthorizationRequest(
            @Parameter(description = "Authorization request id (from QR code)", required = true)
            @PathVariable @NotBlank @Size(max = 256) String id) {
        AuthorizationRequestJWT authorizationRequestJWT = cacheStoreForAuthorizationRequestJWT.remove(id);
        if (authorizationRequestJWT == null || authorizationRequestJWT.authRequest() == null) {
            throw new ResourceNotFoundException("JWT not found for id: " + id);
        }
        return authorizationRequestJWT.authRequest();
    }

    /** Body of the 200 answer to a same-device request (OpenID4VP 1.0 section 8.2). */
    public record WalletResponse(@JsonProperty("redirect_uri") String redirectUri) {
    }

    @Operation(
            summary = "Process authorization response from wallet",
            description = "Receives the VP token and state from the wallet after credential presentation, or an "
                    + "error response (error; error_description is ignored). For a same-device request (created by "
                    + "POST /api/login/wallet/same-device) the answer is a JSON body with redirect_uri "
                    + "(OpenID4VP 1.0 section 8.2): the wallet must send the browser there. For any other "
                    + "request the answer is an empty 200 and the login tab is notified over SSE.")
    @ApiResponse(responseCode = "200", description = "Processed. Same-device: JSON with redirect_uri")
    @ApiResponse(responseCode = "400", description = "Invalid authorization response")
    @ApiResponse(responseCode = "401", description = "VP verification failed")
    @PostMapping("/auth-response")
    public ResponseEntity<WalletResponse> handleAuthResponse(
            @Parameter(description = "OAuth2 state parameter", required = true)
            @RequestParam("state") @NotBlank @Size(max = STATE_MAX_LENGTH) String state,
            @Parameter(description = "Verifiable Presentation token (absent in an error response)")
            @RequestParam(name = "vp_token", required = false) @Size(max = 65536) String vpToken,
            @Parameter(description = "Error code of an Authorization Error Response (same-device only)")
            @RequestParam(name = "error", required = false) @Size(max = 64) String walletError,
            HttpServletRequest request) {
        // The error_description of an Authorization Error Response is deliberately not read: the wallet's text
        // is never logged nor passed on to the Relying Party (only a known error code is, see WalletErrorCodes).

        log.info("Processing auth response");
        log.debug("Oid4vpController -- handleAuthResponse -- Request params: state = {}, vpToken=[{} chars]",
                sanitize(state), vpToken == null ? 0 : vpToken.length());

        String tenant = TenantDomainFilter.getCurrentTenant(request);
        String correlationId = UUID.randomUUID().toString();

        // A random state of a same-device request maps to its login; any other state is the login's own (QR).
        // The alias is single use: the login is consumed by this answer, so the other request dies with it.
        SameDeviceLogin sameDevice = cacheStoreForSameDeviceLogin.remove(state);
        boolean sameDeviceRequest = sameDevice != null;
        String loginState = sameDeviceRequest ? sameDevice.loginState() : state;

        // The answer is classified once and each kind has its own handler, which consumes the login: what the
        // wallet sends never decides whether the login is processed, only how.
        return switch (WalletAnswer.of(vpToken, walletError, sameDeviceRequest)) {
            case WalletAnswer.Presentation(String presentedToken) ->
                    presentationResponse(loginState, presentedToken, sameDeviceRequest, tenant, correlationId);
            case WalletAnswer.WalletError(String errorCode) ->
                    walletErrorResponse(loginState, errorCode, tenant, correlationId);
            case WalletAnswer.Invalid _ -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "vp_token is required");
        };
    }

    /**
     * What the wallet sent to the Response URI: a presentation, an Authorization Error Response
     * (OpenID4VP 1.0 section 8.5, accepted only for a same-device request) or neither.
     */
    private sealed interface WalletAnswer {

        record Presentation(String vpToken) implements WalletAnswer {
        }

        /** @param code one of the {@link WalletErrorCodes} constants, never the wallet's own value */
        record WalletError(String code) implements WalletAnswer {
        }

        record Invalid() implements WalletAnswer {
        }

        static WalletAnswer of(String vpToken, String walletError, boolean sameDeviceRequest) {
            if (vpToken != null && !vpToken.isBlank()) {
                return new Presentation(vpToken);
            }
            Optional<String> code = WalletErrorCodes.normalize(walletError);
            return sameDeviceRequest && code.isPresent() ? new WalletError(code.get()) : new Invalid();
        }
    }

    private ResponseEntity<WalletResponse> presentationResponse(String loginState, String vpToken,
                                                                boolean sameDeviceRequest, String tenant,
                                                                String correlationId) {
        AuthResponseResult result;
        try {
            result = authorizationResponseProcessorService.handleAuthResponse(loginState, vpToken, tenant);
        } catch (Exception ex) {
            // ES-01: VP invalid or any processing failure → emit sso_establish_failed audit, then re-throw
            // The existing OID4VP error handling produces the access_denied response.
            ssoAuditPort.publish(new SsoAuditEvent(
                    SsoAuditEvent.EventType.SSO_ESTABLISH_FAILED,
                    tenant != null ? tenant : "",
                    tenant != null ? tenant : "",
                    null,
                    "FAILURE",
                    correlationId,
                    Instant.now()
            ));
            throw ex;
        }

        if (sameDeviceRequest) {
            // HAIP 1.0 section 5.1 / OpenID4VP 1.0 section 14.2: the wallet gets a redirect_uri with a fresh
            // response_code. Nothing is sent over SSE: the code must reach only the wallet's browser.
            return ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_JSON)
                    .cacheControl(CacheControl.noStore())
                    .body(new WalletResponse(sameDeviceRedirect(loginState, tenant,
                            () -> ssoLoginCompletionWorkflow.resolveSameDeviceRedirect(
                                    tenant, result, () -> extractSubFromVpToken(vpToken), correlationId))));
        }

        // EUD-252: this request comes from the WALLET (possibly another device) — it never gets the
        // SSO cookie. The browser that started the login is sent, over SSE, straight to the RP
        // (unbound login) or to the one-time close URL (browser-bound login, always).
        String browserRedirect;
        try {
            browserRedirect = ssoLoginCompletionWorkflow.resolveBrowserRedirect(
                    tenant, result, () -> extractSubFromVpToken(vpToken), correlationId);
        } catch (LoginCompletionUnavailableException e) {
            // Fail closed (code already revoked and audited): tell the browser, never send the code.
            sseEmitterStore.sendValidationFailed(loginState, "LOGIN_COMPLETION_UNAVAILABLE",
                    "The login could not be completed, please try again");
            throw e;
        }
        sseEmitterStore.send(loginState, browserRedirect);
        return ResponseEntity.ok().build();
    }

    private ResponseEntity<WalletResponse> walletErrorResponse(String loginState, String walletError, String tenant,
                                                               String correlationId) {
        AuthResponseResult errorResult =
                authorizationResponseProcessorService.handleWalletError(loginState, walletError, tenant);
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_JSON)
                .cacheControl(CacheControl.noStore())
                .body(new WalletResponse(sameDeviceRedirect(loginState, tenant,
                        () -> ssoLoginCompletionWorkflow.resolveSameDeviceErrorRedirect(tenant, errorResult, correlationId))));
    }

    private String sameDeviceRedirect(String loginState, String tenant, Supplier<String> resolve) {
        try {
            return resolve.get();
        } catch (LoginCompletionUnavailableException e) {
            // Fail closed (code already revoked and audited): tell the login tab, never send the code.
            sseEmitterStore.sendValidationFailed(loginState, "LOGIN_COMPLETION_UNAVAILABLE",
                    "The login could not be completed, please try again");
            log.warn("event=same_device_redirect_unavailable tenant={}", tenant);
            throw e;
        }
    }

    private String extractSubFromVpToken(String vpToken) {
        try {
            // vpToken arrives Base64-encoded from the HTTP request — decode first (mirrors service layer)
            String decoded = new String(Base64.getDecoder().decode(vpToken), StandardCharsets.UTF_8).trim();

            // Resolve DCQL wrapper: JSON object keyed by credential query IDs → extract first VP token
            String resolved = decoded;
            if (decoded.startsWith("{")) {
                JsonNode dcql = objectMapper.readTree(decoded);
                var fields = dcql.fields();
                while (fields.hasNext()) {
                    var entry = fields.next();
                    JsonNode val = entry.getValue();
                    if (val.isArray() && !val.isEmpty()) {
                        resolved = val.get(0).asText();
                        break;
                    } else if (val.isTextual()) {
                        resolved = val.asText();
                        break;
                    }
                }
            }

            // SD-JWT format: header.payload.sig~disclosure~...~KB-JWT → issuer-signed part is first
            // issuer-signed part = everything before the first "~" (no array indexing: "~" alone is safe)
            int firstSeparator = resolved.indexOf('~');
            String jwt = firstSeparator >= 0 ? resolved.substring(0, firstSeparator) : resolved;
            String[] parts = jwt.split("\\.");
            if (parts.length >= 2) {
                // Base64url may omit padding — add it before decoding
                String padded = parts[1];
                int mod = padded.length() % 4;
                if (mod != 0) padded = padded + "=".repeat(4 - mod);
                byte[] payloadBytes = Base64.getUrlDecoder().decode(padded);
                JsonNode payload = objectMapper.readTree(payloadBytes);
                // AD-3: prefer 'sub' (credential subject) as holder identity per technical-design
                if (payload.has("sub") && !payload.get("sub").isNull()) {
                    String sub = payload.get("sub").asText();
                    if (!sub.isBlank()) return sub;
                }
                // Fallback: in a VP JWT, iss = the presenter (holder DID)
                if (payload.has("iss") && !payload.get("iss").isNull()) {
                    String iss = payload.get("iss").asText();
                    if (!iss.isBlank()) return iss;
                }
            }

            // SD-JWT only: KB-JWT iss = the holder (last non-empty segment after ~)
            if (resolved.contains("~")) {
                String[] sdParts = resolved.split("~", -1);
                String kbJwt = sdParts[sdParts.length - 1];
                if (!kbJwt.isBlank()) {
                    String[] kbParts = kbJwt.split("\\.");
                    if (kbParts.length >= 2) {
                        String padded = kbParts[1];
                        int mod = padded.length() % 4;
                        if (mod != 0) padded = padded + "=".repeat(4 - mod);
                        JsonNode kbPayload = objectMapper.readTree(Base64.getUrlDecoder().decode(padded));
                        if (kbPayload.has("iss") && !kbPayload.get("iss").isNull()) {
                            String kbIss = kbPayload.get("iss").asText();
                            if (!kbIss.isBlank()) return kbIss;
                        }
                    }
                }
            }
        } catch (Exception e) {
            log.warn("Could not extract subject from vpToken: {}", e.getMessage());
        }
        // B5: reject — prevents SHA-256("") session collision from empty/missing subject
        throw new IllegalStateException("VP token contains no usable subject for SSO session establishment");
    }

}
