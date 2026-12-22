package es.in2.vcverifier.oauth2.infrastructure.controller;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import es.in2.vcverifier.oauth2.application.workflow.LoginMethodsWorkflow;
import es.in2.vcverifier.oauth2.application.workflow.LoginMethodsWorkflow.WalletRequestResult;
import es.in2.vcverifier.shared.config.LoginApi;
import es.in2.vcverifier.shared.config.LoginApiProblems;
import es.in2.vcverifier.shared.config.TenantDomainFilter;
import es.in2.vcverifier.sso.application.service.HashingService;
import es.in2.vcverifier.sso.infrastructure.web.SsoBrowserBindingCookie;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@LoginApi
@RestController
@RequestMapping("/api/login")
@RequiredArgsConstructor
@Tag(name = "Login", description = "Login methods offered by the login screen")
public class LoginMethodsController {


    private final LoginMethodsWorkflow loginMethodsWorkflow;
    private final SsoBrowserBindingCookie ssoBrowserBindingCookie;
    private final HashingService hashingService;

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record LoginMethodsResponse(
            List<String> methods,
            @JsonProperty("essential_level") String essentialLevel) {
    }

    public record WalletRequestResponse(
            String authRequest,
            @JsonProperty("expires_in") long expiresIn) {
    }

    @Operation(summary = "List the methods offered in an open login")
    @ApiResponse(responseCode = "200", description = "Methods offered, in the order of the client registration")
    @ApiResponse(responseCode = "400", description = "The state parameter is missing")
    @ApiResponse(responseCode = "404", description = "No open login for this state in the tenant")
    @GetMapping("/methods")
    public ResponseEntity<Object> methods(
            @Parameter(description = "The state of the open login", required = true) @RequestParam String state,
            HttpServletRequest request) {
        return loginMethodsWorkflow.loginMethods(state, TenantDomainFilter.getCurrentTenant(request))
                .<ResponseEntity<Object>>map(login ->
                        ResponseEntity.ok(new LoginMethodsResponse(login.methods(), login.essentialLevel())))
                .orElseGet(() -> loginNotFound(request));
    }

    @Operation(summary = "Create the wallet request of an open login",
            description = "Creates the OID4VP request for the login when the person chooses the wallet. "
                    + "Calling it again returns the same request while it is valid.")
    @ApiResponse(responseCode = "200", description = "Wallet request, shown as a QR code or opened on the same device")
    @ApiResponse(responseCode = "400", description = "The state parameter is missing")
    @ApiResponse(responseCode = "404", description = "No open login for this state in the tenant")
    @ApiResponse(responseCode = "409", description = "The login does not offer the wallet method")
    @PostMapping("/wallet")
    public ResponseEntity<Object> wallet(
            @Parameter(description = "The state of the open login", required = true) @RequestParam String state,
            HttpServletRequest request) {
        WalletRequestResult result = loginMethodsWorkflow.startWallet(state, TenantDomainFilter.getCurrentTenant(request));
        return switch (result) {
            case WalletRequestResult.Created(String authRequest, long expiresIn) ->
                    ResponseEntity.ok(new WalletRequestResponse(authRequest, expiresIn));
            case WalletRequestResult.LoginNotFound _ -> loginNotFound(request);
            case WalletRequestResult.MethodNotOffered _ -> error(HttpStatus.CONFLICT, "method_not_offered",
                    "Method not offered", "This login does not offer the wallet.", request);
            case WalletRequestResult.BindingRejected _ -> bindingRejected(request);
        };
    }

    @Operation(summary = "Create the same-device wallet request of an open login",
            description = "Creates a second OID4VP request for the login, for the person who opens the wallet "
                    + "on this device (OpenID4VP 1.0 section 8.2, HAIP 1.0 section 5.1). The QR request of the "
                    + "login is not changed. After the wallet answers, it sends the browser back to the Verifier "
                    + "with a response_code. Needs the browser-binding cookie of the login, so call it with "
                    + "credentials. Each call returns a new request. The first request answered completes the "
                    + "login and the others stop working.")
    @ApiResponse(responseCode = "200", description = "Same-device wallet request, to open in the wallet on this device")
    @ApiResponse(responseCode = "400", description = "The state parameter is missing")
    @ApiResponse(responseCode = "403", description = "The request has no valid browser-binding cookie for this login")
    @ApiResponse(responseCode = "404", description = "No open login for this state in the tenant")
    @ApiResponse(responseCode = "409", description = "The login does not offer the wallet method")
    @PostMapping("/wallet/same-device")
    public ResponseEntity<Object> walletSameDevice(
            @Parameter(description = "The state of the open login", required = true) @RequestParam String state,
            HttpServletRequest request) {
        String browserBindingHash = ssoBrowserBindingCookie.readValue(request).map(hashingService::sha256).orElse(null);
        WalletRequestResult result = loginMethodsWorkflow.startSameDeviceWallet(
                state, TenantDomainFilter.getCurrentTenant(request), browserBindingHash);
        return switch (result) {
            case WalletRequestResult.Created(String authRequest, long expiresIn) ->
                    ResponseEntity.ok(new WalletRequestResponse(authRequest, expiresIn));
            case WalletRequestResult.LoginNotFound _ -> loginNotFound(request);
            case WalletRequestResult.MethodNotOffered _ -> error(HttpStatus.CONFLICT, "method_not_offered",
                    "Method not offered", "This login does not offer the wallet.", request);
            case WalletRequestResult.BindingRejected _ -> bindingRejected(request);
        };
    }

    private static ResponseEntity<Object> bindingRejected(HttpServletRequest request) {
        return error(HttpStatus.FORBIDDEN, "browser_binding_rejected",
                "Browser not bound to this login", "This login was not started in this browser.", request);
    }

    private static ResponseEntity<Object> loginNotFound(HttpServletRequest request) {
        return error(HttpStatus.NOT_FOUND, "login_not_found",
                "Login not found", "There is no open login for this state.", request);
    }

    private static ResponseEntity<Object> error(HttpStatus status, String type, String title, String detail,
                                                HttpServletRequest request) {
        return LoginApiProblems.problem(status, type, title, detail, request);
    }
}
