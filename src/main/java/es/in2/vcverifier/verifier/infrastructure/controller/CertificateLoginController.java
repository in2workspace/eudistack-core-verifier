package es.in2.vcverifier.verifier.infrastructure.controller;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import es.in2.vcverifier.shared.config.CertificateLoginFilter;
import es.in2.vcverifier.shared.config.LoginApi;
import es.in2.vcverifier.shared.config.LoginApiProblems;
import es.in2.vcverifier.shared.config.TenantDomainFilter;
import es.in2.vcverifier.shared.crypto.ClientCertificateHeaders;
import es.in2.vcverifier.verifier.application.workflow.CertificateLoginWorkflow;
import es.in2.vcverifier.verifier.application.workflow.CertificateLoginWorkflow.Outcome;
import es.in2.vcverifier.verifier.domain.model.CertificateLoginReason;
import es.in2.vcverifier.verifier.domain.model.CertificateKind;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Collections;
import java.util.Locale;

@LoginApi
@RestController
@RequestMapping("/api/login")
@RequiredArgsConstructor
@Tag(name = "Login", description = "Login with the client certificate of the TLS connection")
public class CertificateLoginController {

    static final String RETRY_AFTER_SECONDS = "30";
    private static final String CERTIFICATE_NOT_ACCEPTED = "Certificate not accepted";
    private static final String STATE = "state";

    private final CertificateLoginWorkflow certificateLoginWorkflow;

    public record CertificateLoginRequest(String state) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CertificateLoginResponse(@JsonProperty("redirect_uri") String redirectUri,
                                           @JsonProperty("display_name") String displayName,
                                           @JsonProperty("certificate_kind") String certificateKind) {
    }

    private record Problem(HttpStatus status, String type, String title, String detail) {
    }

    @Operation(summary = "Authenticate the person with the client certificate of the TLS connection",
            description = "Completes the open login of the state when the certificate is a valid qualified "
                    + "certificate of a natural person that meets the level the application requires as essential.")
    @ApiResponse(responseCode = "200", description = "Login completed; the login screen goes to redirect_uri")
    @ApiResponse(responseCode = "400", description = "The body is missing or not valid, or it has no state")
    @ApiResponse(responseCode = "401", description = "No client certificate in the connection")
    @ApiResponse(responseCode = "403", description = "Certificate rejected, or level not met")
    @ApiResponse(responseCode = "404", description = "No open login for this state in the tenant, or it does not offer the certificate")
    @ApiResponse(responseCode = "500", description = "The login could not be completed after the certificate was accepted")
    @ApiResponse(responseCode = "503", description = "The trust validation service is not available")
    @PostMapping(path = "/certificate",
            produces = {MediaType.APPLICATION_JSON_VALUE, MediaType.APPLICATION_PROBLEM_JSON_VALUE})
    public ResponseEntity<Object> certificate(@RequestBody CertificateLoginRequest body, HttpServletRequest request) {
        return login(body.state(), request);
    }

    @Operation(summary = "Authenticate the person with the client certificate of the TLS connection, from a form",
            description = "The same login as the JSON request, sent as a CORS simple request (tenant in the query, "
                    + "state in the form) so the browser opens a single TLS connection and asks for the certificate once.")
    @ApiResponse(responseCode = "200", description = "Login completed; the login screen goes to redirect_uri")
    @PostMapping(path = "/certificate", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
            produces = {MediaType.APPLICATION_JSON_VALUE, MediaType.APPLICATION_PROBLEM_JSON_VALUE})
    public ResponseEntity<Object> certificateForm(@RequestParam(name = STATE, required = false) String state,
                                                  HttpServletRequest request) {
        return login(state, request);
    }

    private ResponseEntity<Object> login(String state, HttpServletRequest request) {
        if (state == null || state.isBlank()) {
            return LoginApiProblems.invalidRequest(HttpStatus.BAD_REQUEST, "The request body is not valid.", STATE,
                    request);
        }
        Outcome outcome = certificateLoginWorkflow.login(
                state,
                TenantDomainFilter.getCurrentTenant(request),
                new ClientCertificateHeaders(
                        request.getHeader(CertificateLoginFilter.ALB_CLIENT_CERT_HEADER),
                        request.getHeader(CertificateLoginFilter.CLIENT_CERT_HEADER),
                        Collections.list(request.getHeaders(CertificateLoginFilter.CLIENT_CERT_CHAIN_HEADER))));
        return switch (outcome) {
            case Outcome.Completed(String redirectUri, String displayName, CertificateKind kind) ->
                    ResponseEntity.ok(new CertificateLoginResponse(redirectUri, displayName, kind.name().toLowerCase(Locale.ROOT)));
            case Outcome.Rejected(CertificateLoginReason reason) -> rejected(problem(reason), request);
        };
    }

    private static ResponseEntity<Object> rejected(Problem problem, HttpServletRequest request) {
        ResponseEntity.BodyBuilder response = LoginApiProblems.response(problem.status());
        if (problem.status() == HttpStatus.SERVICE_UNAVAILABLE) {
            response.header(HttpHeaders.RETRY_AFTER, RETRY_AFTER_SECONDS);
        }
        return response.body(LoginApiProblems.body(problem.status(), problem.type(), problem.title(), problem.detail(),
                request));
    }

    private static Problem problem(CertificateLoginReason reason) {
        return switch (reason) {
            case CERTIFICATE_MISSING -> new Problem(HttpStatus.UNAUTHORIZED, "certificate_missing",
                    "No certificate", "No client certificate was presented.");
            case LOGIN_NOT_FOUND -> new Problem(HttpStatus.NOT_FOUND, "login_not_found",
                    "Login not found", "There is no open login for this state.");
            case VALIDATION_UNAVAILABLE -> new Problem(HttpStatus.SERVICE_UNAVAILABLE, "trust_validation_unavailable",
                    "Trust validation unavailable", "The certificate cannot be checked right now.");
            case LEVEL_NOT_MET -> new Problem(HttpStatus.FORBIDDEN, "level_not_met",
                    "Level not met", "The certificate does not meet the level the application requires.");
            case CERTIFICATE_NOT_NATURAL_PERSON -> new Problem(HttpStatus.FORBIDDEN, "certificate_not_natural_person",
                    CERTIFICATE_NOT_ACCEPTED,
                    "The certificate is a seal or an entity certificate, not a certificate of a person.");
            case CERTIFICATE_REPRESENTATIVE -> new Problem(HttpStatus.FORBIDDEN, "certificate_representative",
                    CERTIFICATE_NOT_ACCEPTED,
                    "The certificate is a representative certificate. The person acts on behalf of an entity.");
            case CERTIFICATE_NOT_QUALIFIED -> new Problem(HttpStatus.FORBIDDEN, "certificate_not_qualified",
                    CERTIFICATE_NOT_ACCEPTED, "The certificate is not a qualified certificate.");
            case CERTIFICATE_REVOKED -> new Problem(HttpStatus.FORBIDDEN, "certificate_revoked",
                    CERTIFICATE_NOT_ACCEPTED, "The certificate is revoked or suspended.");
            case CERTIFICATE_EXPIRED -> new Problem(HttpStatus.FORBIDDEN, "certificate_expired",
                    CERTIFICATE_NOT_ACCEPTED, "The certificate is expired or not yet valid.");
            case INTERNAL_ERROR -> new Problem(HttpStatus.INTERNAL_SERVER_ERROR, "internal_error",
                    "Internal error", "The login could not be completed.");
        };
    }
}
