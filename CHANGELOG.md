# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed (login wait: 5 minutes)

- **The wallet request of a login lives 300 seconds, not 120.** Property `verifier.backend.login-timeout-seconds`, environment variable `VERIFIER_OAUTH2_LOGIN_TIMEOUT_SECONDS` (default `300`). The SSE stream lives this time plus 30 seconds. The login UI must use the same value (`LOGIN_TIMEOUT_MS = 300_000`). The same-device `response_code` lives 60 seconds, always less than the login wait.
- **The signed OpenID4VP request object expires with the login wait**, not after a fixed 5 minutes: its `exp` is `iat` plus `verifier.backend.login-timeout-seconds`, the same time its cached copy lives. With a longer wait the request no longer expires while the login is still open.
- **A new QR of the same login after the QR expired** (PRD EUD-296 AC-17): `POST /api/login/wallet` on a login whose wallet request has expired creates a new request of the same login (same `state`, new nonce) instead of answering `404`. It can be asked for until the method-selection time of the login ends (`/authorize` plus `verifier.backend.login-selection-timeout-seconds`, 600 by default), and the new request never lives past that moment. With less than 30 seconds of that time left, the answer is still `404` and the user goes back to the relying party. A login opened by the previous version has no renewal time and is not renewed. The login UI needs no change: it already asks for the request again when it shows a new QR.
- **After the QR expired the login is still open for the other methods** while the method selection lasts: `GET` of the login methods answers them, the certificate login completes, and `POST /api/login/abort` treats the login as in progress (only the browser that started it can cancel it, as `login_cancelled`). The login is open until the later of the end of its wallet request and the end of the method selection. The wallet's answer is still checked against its request only.
- **Only the last same-device request of a login can be answered**: each `POST /api/login/wallet/same-device` replaces the previous same-device request of the login and invalidates it (its alias and its request object), and a new QR invalidates it too, because it carries the old nonce. Before, every call left another alias and another signed request object in the caches until they expired.
- **`POST /api/login/wallet/same-device` counts for the authentication rate limit** (30 per minute and address), like the other endpoints that sign or verify.

### Added (same-device return, HAIP 1.0 section 5.1)

- **The wallet gets a `redirect_uri` after a same-device presentation** (OpenID4VP 1.0 sections 8.2, 13.3 and 14.2). The login page asks for a same-device request with `POST /api/login/wallet/same-device?state=...` (it needs the `__Host-sso-tx` cookie of the login) and passes the returned `openid4vp://` URL to the wallet on the same device. The QR request is not changed. The wallet answers on `POST /oid4vp/auth-response` and gets `200 application/json` with `{"redirect_uri": "https://<verifier host>/api/login/complete?response_code=<code>"}`. The wallet must open it in the browser that started the login. A same-device request without the cookie of the login answers `403` and changes nothing in the login (it does not create its QR request either).
- **`response_code`**: 256 bits from a CSPRNG, base64url, single use, valid for 60 seconds, stored only as a SHA-256 hash. `GET /api/login/complete?response_code=...` also needs the `__Host-sso-tx` cookie of the same login, compared in constant time. With a valid code and cookie it works as the existing close step: SSO session and 302 to the relying party with the authorization code. With a wrong, reused or expired code, or a missing or different cookie, there is no session, the authorization code is revoked and the user goes back to the relying party with `access_denied`. A wallet error response (`error=access_denied`, ...) on a same-device request also gets a `redirect_uri` that takes the browser back to the relying party with the OAuth error. The wallet's `error_description` is not read: it is never logged nor passed on.
- The QR (cross-device) request keeps its behaviour: empty `200` and the redirect to the login tab over SSE. The QR request and the same-device requests belong to the same login: the first one the wallet answers completes it and the others stop working. For a same-device request nothing is sent over SSE.

### Fixed (EUD-402)

- **Corporate, professional body and public employee certificates can log in; representative certificates cannot**: a certificate with `organizationIdentifier` is no longer refused as `certificate_not_natural_person`. Seals are still told apart by the DSS qualification. A `QC for eSig` certificate is rejected as `certificate_representative` (403) when one of its `certificatePolicies` is a representative policy, or when it carries `organizationIdentifier` without an accepted entity-linked policy. Level, identity and tokens do not change.
- **New setting `verifier.certificate-login.certificate-policies`**: the `representative` and `entity-linked-accepted` OID lists, with defaults in `application.yaml`. An OID also matches its sub-branches. The startup stops on a malformed OID, an empty `representative` list or an accepted branch that covers a representative policy. An unreadable `certificatePolicies` extension is rejected as `certificate_representative`.
- **New reason `CertificateRepresentative`**: API code `certificate_representative` and `CertificateAuthentication` `Denied` audit event.
- **Audit catalogue 2.6.0**. **Before deploying**: the Audit API must already run it; otherwise it rejects every event of the Verifier as `unknown_event_type`.

### Fixed (EUD-399)

- **A machine without pre-registration must prove possession of its attestation key**: the `client_credentials` grant with a `client_assertion` now verifies the signature of the `client_assertion` with the key bound to the machine attestation (`cnf.jwk`, `cnf.kid`, or the `did:key` of `mandatee.id` for a `jwt_vc_json` attestation without `cnf`), and the presentation in `vp_token` must be signed by that same key. Before, a copy of the attestation was enough to get a token. A refusal answers `invalid_client` and leaves a `SystemAuthenticated` `Denied` with `InvalidAttestation`.
- **The `client_assertion` lives 5 minutes at most**: it must carry `iat`, `exp` must be after `iat`, `exp - iat` cannot exceed 300 seconds (not configurable), and `iat` cannot be more than 60 seconds in the future. `iat` and `exp` are in seconds; an assertion with them in milliseconds is refused.
- **Before deploying**: every system that asks for a token this way (Issuer and Wallet Unit Service audit clients, issuance portal, DOME adapter, the Verifier's own audit client) must sign the `client_assertion` and the presentation with the key of its attestation's `cnf`, with `iat` and `exp` in seconds.

- **Audit events `CertificateAuthentication` and `IamSessionEstablished`** (catalogue 2.4.0), logged and sent to the audit outbox without ever blocking the login. All the events of one login share its correlation id. The Verifier now emits under catalogue 2.4.0: deploy the Audit API with it first.

### Security (EUD-401, version 3.7.1)

- **A status list is accepted only when it is signed with a certificate of the attestation issuer's holder**: the signature of a Token Status List (SD-JWT) or a Bitstring Status List (W3C) was checked with any certificate the list itself carried, so whoever controlled the list's address could serve a list signed by another organization, or by nobody, and make a revoked attestation look valid. Now the certificate that signs the list must carry exactly one `organizationIdentifier`, and it must be the holder of the attestation's issuer (`iss` or `issuer`, without `did:elsi:`); another certificate of the same holder is still accepted (rotation, single-use certificates of a QTSP). A Token Status List signed with the key of a DID, without `x5c`, is accepted only when that DID is the attestation's issuer. Otherwise the status cannot be told, as with a list whose signature does not verify, and the attestation is not valid. This leaves out lists of another holder or without a holder; it does not prove that the issuer signed the list: the chain of the list's certificate is still not validated against a trust anchor, so a self-signed certificate that copies the issuer's `organizationIdentifier`, which is public, is still accepted until EUD-264.
- **A W3C attestation whose `credentialStatus` has no `type` is rejected**: the Verifier tried each status list verifier in turn and skipped the ones that failed, so a list of another holder, or an unreachable one, could end in the DOME `PlainListEntity` verifier, which answers "not revoked" without looking. The current schemas require the `type`; only attestations of the legacy schemas without it are affected.

### Changed (EUD-390, version 3.7.0)

- **EUD-390 — The Verifier compiles without the private audit starter** (DT-002 AD-12). Gradle builds in two modes, chosen by `enableAudit`: it turns on by itself with GitHub Packages credentials (`GITHUB_TOKEN` or `gpr.token`) and is forced with `-PenableAudit=true|false`. Forced on without credentials, the build fails with a message instead of falling back to the public mode.
  - **Public mode** (no credentials, an outside clone or a PR from a fork): no GitHub Packages repository, no starter, only `src/main` and `src/test`; the audit trail is the no-op.
  - **Full mode**: the starter in `auditImplementation` (its version is declared only there), the source sets `src/audit` (`StarterAuditTrailAdapter`, `VerifierAuditContextResolver` and `AuditContextFilterConfig`, `MachineAuditAccessTokenProvider`) and `src/auditTest` (their tests, `AuditContextFilterConfigTest` and `AuditOutboxFlowIT`), the `auditTest` task in `check`, and `bootJar` with the audit classes in `BOOT-INF/classes` and the starter in `BOOT-INF/lib`. JaCoCo and SonarCloud count `src/audit`; the SBOM includes the starter.
- **EUD-390 — The audit trail never turns off in silence**: the no-op adapter logs a WARN when it is created, and with `auditoria.required=true` (`AUDIT_REQUIRED`, default `false`) the service does not start on it. With `auditoria.publisher.enabled=true` on a build without the adapter, `AuditAdapterGuard` stops the start-up and says so.
- **EUD-390 — Dockerfile**: `ARG ENABLE_AUDIT`, empty by default (Gradle decides by the credentials), passed to Gradle as `-PenableAudit` only when it has a value. `GITHUB_ACTOR` and `GITHUB_TOKEN` stay empty by default and only in the build stage. `SKIP_TESTS=true` also skips `auditTest`.
- **EUD-390 — CI**: the shared workflows of `eudistack-devops-workflows` build every PR in public mode without any secret (an import of `com.eudistack.auditoria` in `src/main` or `src/test` fails it) and in full mode only on PRs of this repository; `cd-dev.yml` and `release.yml` pass `enable-audit: true`, so DEV, STG and PRO images are built with the starter and their JAR is checked before it is published.

**Deploy note (EUD-390):** the shared workflows are merged (in2workspace/eudistack-devops-workflows#7) and `pr.yml`, `cd-dev.yml`, `release.yml` and `codeql.yml` point at their merge commit `9c891b0`. `AUDIT_REQUIRED=true` goes to DEV and STG through the IaC once the new image runs there. Import the project in the IDE with `enableAudit=true` (credentials in `~/.gradle/gradle.properties`) to see `src/audit`.

### Changed (EUD-397, version 3.6.1)

- **Audit event `SystemAuthenticated` identifies the system**: in a `Success`, the actor keeps the `client_id` as its id and now carries what the verified attestation says of the system: the name (`mandatee.domain`, otherwise `mandatee.serviceName`), the organization (`mandator.organizationIdentifier`) and the attestation id (`id`, otherwise `jti`). The details carry `attestation_type`. What the attestation does not have is left out, and `Denied` and `Failure` carry nothing of it. A text the audit trail cannot hold (over 256 characters, with control or invisible characters, with more than four combining marks in a row, or shaped like a token) counts as missing, so it does not stop the token. The catalogue does not change.
- **The Verifier's own provider is the only one that handles `client_credentials`**: a refused machine gets `invalid_client`, and an internal failure `server_error`.

### Added (version 3.6.0)

- **Power domain per tenant for machines that are not pre-registered**: new setting `verifier.tenant-power-domains` (list of `<tenant>=<DOMAIN>` entries, empty by default; env `VERIFIER_TENANTPOWERDOMAINS`, comma separated, e.g. `VERIFIER_TENANTPOWERDOMAINS=dome-dev2=DOME`; the tenant is matched trimmed and case-insensitive, a malformed entry stops the startup). The `client_credentials` grant of an unregistered machine is accepted when one of its `mandate.power[].domain` equals the power domain of the request tenant. A tenant not listed keeps using its own name (current behaviour), and a mapping to `EUDISTACK` is ignored with a warning. The `tenant` claim of the token is still the tenant name, and pre-registered clients are unchanged. Example: `dome-dev2=DOME` makes `dome-dev2` accept credentials with domain `DOME` and refuse `DOME-DEV2`.

### Added (EUD-244, version 3.5.0)

- **EUD-244 — Audit events (catalogue 2.2.0)**: `SystemAuthenticated` for the client-credentials grant of machine clients and `ExternalSystemAccess` for the calls to the client registry and the trusted list, handed through the `AuditTrailPort` to the transactional audit outbox of `auditoria-spring-boot-starter` when `auditoria.publisher.enabled=true`. Both switches (`auditoria.publisher.enabled`, `auditoria.dispatcher.enabled`) are off by default and the Verifier behaves as before.
- **EUD-244 — Audit context before Spring Security**: the audit context is opened ahead of the security filter chain, where the token endpoint authenticates clients.
- **EUD-244 — Audit API token as a machine**: with `auditoria.dispatcher.enabled=true` the Verifier asks its own token endpoint for the token of the Audit API (`client_credentials` with its machine attestation), instead of holding a bearer. It needs `AUDIT_M2M_TOKEN_URL` (https; plain http only on localhost or with `auditoria.client.allow-insecure-http=true`), `AUDIT_M2M_TENANT`, `AUDIT_M2M_CLIENT_ID`, `AUDIT_M2M_CREDENTIAL`, `AUDIT_M2M_PRIVATE_KEY` and `AUDIT_M2M_ASSERTION_AUDIENCE`, and does not start without them. The token has the audience of the Verifier (PA-03).
- **EUD-244 — Refused machines do not flood the trail**: a refused authentication with a `client_id` that is too long or has unexpected characters is not reported, and the refusals of one client, tenant and reason, and all of them together, are limited per minute. An accepted one is always reported, with the validated system as the actor, and a failure to report it answers `server_error`.

### Fixed (EUD-373, version 3.5.2)

- **A login that expires on the method selection can still return the user to the application**: pending logins are now kept for the longest login expiry plus a margin (20 minutes with the default settings, 10 before), so `/api/login/abort` still returns the application's address with `access_denied`, `login_timeout`, the `state` and the `iss` after the login expired. Past the margin it still answers 404. An expired login still cannot be completed: every login path checks the login's own expiry, not the cache's.
- **New setting `verifier.backend.login-expiry-margin-seconds`** (`VERIFIER_OAUTH2_LOGIN_EXPIRY_MARGIN_SECONDS`, 600 s by default, global): the margin above. A negative value, or one above 3600 s, is rejected at startup.

### Fixed (EUD-393, version 3.5.3)

- **A certificate with a passport number can log in**: a `serialNumber` of the form `PAS<country>-<number>` (ETSI EN 319 412-1 §5.1.3) was refused as `certificate_not_qualified`. It now works like an `IDC` one, and the clients with the `personal_administrative_number` scope receive the number. `PNO` and `TIN` are still refused.

### Added

- **EUD-313 — login with a qualified certificate**: each client declares its `loginMethods` (`wallet`, `x509`) and the tenant enables `x509` in `verifier.certificate-login.tenants`. `POST /api/login/certificate` reads the certificate from `Client-Cert` and `Client-Cert-Chain` (RFC 9440, as the CloudFront mTLS distribution forwards them), takes the tenant from `X-Tenant`, validates the certificate with the trust validation service (DSS) and completes the login. The `sub` is an HMAC of tenant, country and identification number.
- **Certificate headers only on the certificate login**: a `Client-Cert` or `Client-Cert-Chain` header on any path other than `/api/login/certificate` gets an empty `403`. The Verifier does not check where the certificate login comes from: that is left to the network (the CloudFront mTLS distribution and its ALB rule). Its CORS allows the tenants' `loginOrigin` with credentials: all of them on the preflight, only the `X-Tenant` one on the `POST`.
- **Request headers up to 32 KB** (`server.max-http-request-header-size`), so a client certificate chain of 3 or 4 certificates fits.
- **eIDAS level in the login**: `acr_values` and `claims.id_token.acr` are read (essential or not), the tokens carry `acr` and `amr`, DCQL profiles declare an `assuranceLevel`, and discovery advertises both levels and `claims_parameter_supported`.
- **`GET /api/login/methods` and `POST /api/login/wallet`** for the login screen; the wallet request is created only when the person chooses it.
- **SSO session with method and level** (Flyway `V9`): a session is reused only for a method and level the new login accepts, and a session of an expired certificate is ended.

### Changed

- **Login API errors** are `application/problem+json` with snake_case codes (`login_not_found`, `certificate_revoked`, …); `trust_validation_unavailable` carries `Retry-After`.
- **SD-JWT presentations require a KB-JWT.**
- **`/authorize` binds the browser (`__Host-sso-tx`) in every tenant**, with or without SSO, so a login in progress can be cancelled from the browser that started it. The return to the application now goes through `/api/login/complete` in every tenant; SSO reuse still requires SSO.

### Fixed

- **Certificate login through CloudFront**: CloudFront sends `Client-Cert` and `Client-Cert-Chain` with `+`, `/` and `=` percent-encoded (`%2B`, `%2F`, `%3D`), so every certificate was refused as unreadable (`certificate_missing`). The Verifier now decodes those three escapes before reading the base64; the plain RFC 9440 form still works.
- `userinfo` answers with the claims of the ID token, the token request splits its scope on any whitespace, and the wallet login timer starts when the person chooses the wallet.

## [3.4.3] - 2026-11-13

EUD-363 — Login with Keycloak as broker.

### Fixed

- **The client `state` can be up to 2048 characters** (was 128 at `POST /oid4vp/auth-response`, none at `/oidc/authorize`). The 128-character cap rejected the wallet's presentation with a `400`, so a login started by a client with a longer `state`, such as Keycloak acting as broker (130+ characters, more for a long `redirect_uri`), never completed. Both endpoints now share the same maximum, and `/oidc/authorize` answers a longer `state` with `invalid_request` to the client, as it does with the other errors of the request, instead of opening a login that could never finish.
- **The `auth-response` DEBUG log line sanitizes the `state`**, as the rest of the service does, so a `state` with line breaks can no longer forge log lines (CWE-117).

## [3.4.2] - 2026-11-05

EUD-26 — Observability aligned with the Wallet EBW, the reference configuration.

### Changed

- **The service reports as `verifier-core`** (was `eudistack-core-verifier`) in traces, metrics and logs, the name set by the observability convention. OpenObserve filters or dashboards on the previous name must use the new one.
- **Traces use Spring Boot's native OTLP/gRPC exporter** (`management.otlp.tracing.transport: grpc`). Deployments must set `MANAGEMENT_OTLP_TRACING_EXPORT_ENABLED=true` and remove `SPRING_AUTOCONFIGURE_EXCLUDE`, which would turn this exporter off, `MANAGEMENT_OTLP_GRPC_TRACING_ENABLED` and `OTEL_EXPORTER_OTLP_ENDPOINT`.
- **Trace sampling reads `OTEL_SAMPLING_PROBABILITY`**, the same variable as the Issuer and the Wallet EBW, instead of `OTEL_TRACES_SAMPLER_ARG`, which is the ADOT agent's sampler. Default still `1.0`. Deployments that set `OTEL_TRACES_SAMPLER_ARG` for Spring must rename it.
- **Masking**: the replacement is `***`, and URL-encoded emails (`%40`), which reach the DEBUG logs in query strings, and authorization codes (`code=` or a JSON `code` field whose value has a digit), `otp`, `id_token` and camelCase token keys are now masked. Unsigned JWTs stay masked. An empty argument array replaces `null` in masked events, and a null MDC no longer fails.
- **Exceptions and key-value pairs are masked on their way to OpenObserve.** The message, causes and suppressed exceptions now travel masked in `exception.type`, `exception.message` and `exception.stacktrace`, which depend on `captureKeyValuePairAttributes`.
- **More values are masked**: keys with a prefix or in camelCase (`db_password`, `jwtSecret`, `vp_token`), `pre-authorized_code`, `txCode`, `pin`, `Authorization: Basic`, the disclosures and key binding JWT of an SD-JWT, and the whole of a quoted value with spaces. Numeric key-value pairs are masked by their key. Messages over 16 KB are truncated before masking. The email, JWT and `code` rules stay linear on long inputs.
- **Console pattern** moved from `logging.pattern.level` to `logback-spring.xml`, with the same content. The `io.micrometer.registry.otlp` and `io.opentelemetry.exporter` loggers leave DEBUG.
- The logging classes moved to `shared/config/logging`.

### Removed

- `OtlpGrpcTracingConfig`: its dual export (HTTP to Jaeger plus gRPC to the collector) is no longer used in any environment.
- `SpringApplicationProperties`, which only `MicrometerMetricsConfig` read.

### Fixed

- **HTTP traces and `http.server.requests` report the real tenant instead of `unknown`.** The global observation filter overwrote the tenant set by `TenantServerRequestObservationConvention`, because it read the MDC when it was already empty. It now keeps a tenant already on the observation. OpenObserve filters or dashboards on `tenant=unknown` must use the real tenant.
- **Observations no longer report the first segment of an IP host as a tenant** (`127` for `127.0.0.1`): they report `unknown`. Tenant resolution for the rest of the service does not change.

## [3.4.1] - 2026-10-22

### Fixed

- **Login QR was hard to scan because its content was too long**: the QR `request_uri` now uses a short 8-character id (base64url, 48 random bits) instead of a UUID, a shorter path (`/oid4vp/r/{id}`) and no longer percent-encodes `:` and `/`. In DEV/STG the QR drops from version 9 (53 modules) to version 7 (45 modules), so each module is larger on screen. The previous `/oid4vp/auth-request/{id}` path is still served during the transition.

## [3.4.0] - 2026-10-16

### Added

- **Unit tests to bring Sonar coverage above 80%** (test-only): `AuthorizationResponseProcessorServiceImpl`, `TokenStatusListVerifier`, `TenantSsoConfigYamlProvider`, `CryptoComponent`.
- **`POST /api/login/abort?state=…`**: when a QR login times out, returns the `access_denied` redirect to the client that started it (built from the cached, validated `redirect_uri`) instead of always sending the user to the Issuer. Unknown state → `404`.

### Fixed

- **EUD-300 — tenant SSO session was only reused with `prompt=none`**: a browser with a valid `__Secure-sso-<tenant>` cookie that hit `/oidc/authorize` without `prompt` always got the QR login, and JAR requests (`request` / `request_uri`) never attempted reuse (OIDC Core 1.0 §3.1.2.1, EUD-300 FR-03/FR-05). Now, on both paths (for JAR, `prompt` and `max_age` come from the signed request object only, RFC 9101 §6.3):
  - `prompt` absent → reuse the session; if reuse is not allowed (no session, expired, client not in the catalog, `max_age` exceeded, failure), continue silently to the QR flow.
  - `prompt=none` → unchanged (code, or `login_required` / `interaction_required`).
  - `prompt=login` → no reuse, QR flow.
  - `none` combined with another value, or a malformed `max_age` / `prompt` → `invalid_request` to the client.

  Reuse now runs only after the client, the `redirect_uri`, the scope and (JAR) the request-object signature are validated; before, a `prompt=none` request could get its error redirect on a `redirect_uri` not registered for that client. Audit, client-activity tracking (ADR-108) and metrics are unchanged.
- **ID Token `auth_time` on SSO reuse was the token issue time**: it is now the time of the original QR login, so clients can enforce freshness (OIDC Core §2).
- **Authorization responses**: all code and error redirects now carry `iss` (RFC 9207, advertised as `authorization_response_iss_parameter_supported`), keep any query already present in the registered `redirect_uri`, and the `/oidc/authorize` errors carry an `error_description`. `/oidc/authorize` only follows redirects it created on purpose (`AuthorizationRedirectException`); any other error gets a 400. A registered `redirect_uri` on which no response can be built is rejected at `/oidc/authorize` instead of failing with a 500 after the wallet presentation.
- **SSO session id and unsanitized request values in logs**: SSO failure logs no longer include the session id (the cookie value) or exception messages that may echo it (class names at WARN, throwable at DEBUG), and request-supplied values (`state`, `client_id`, `request_uri`, …) are sanitized before logging (CWE-117).
- **Sonar blockers**: `BackendConfig` fails fast with a clear message when no `DOME` trust framework is configured, and `Oid4vpController` no longer fails on SD-JWT tokens made only of `~` separators.
- **`POST /api/login/abort` could cut a login still in progress**: it now only aborts a login whose timeout has passed.
- **Wallet presentation at the login timeout could both complete and abort the login**: the pending login is now removed atomically, and the login SSE stream lives 30 s longer than the login so the redirect still reaches the browser.
- **Issuer console login offered credentials without the required power**: with the new optional `access_profile=issuer_access` parameter, the DCQL query only asks for employee credentials with the Onboarding/Execute or SysAdmin power. Requests without it are unchanged.
- **Login redirect no longer sends `homeUri`**: it was built from the client id, not a URL, so the login logo led to a broken page (see `eudistack-mfe-login` 3.3.8).
- **Login QR countdown froze around 30 s in DEV/STG/PROD**: CloudFront closed the idle login SSE stream with a 504; the stream now sends a `:keep-alive` comment every 15 s.
- **Login SSE stream ended with a 503 on timeout**: it is now closed cleanly.
- **EUD-149 — SSO repository failed on the shared `verifier` schema**: `SsoSessionJdbcRepository` no longer sets a per-tenant `search_path`; tenant isolation stays in the `WHERE tenant = ?` clauses.
- **EUD-149 — catalog-rejected SSO audit events now carry `reason=client_not_eligible`.**
- **EUD-149 — reverted the Flyway `table` default in `application.yaml`**: it only applied to local Docker Compose and would have re-run all migrations in STG/DEV; it now lives in `eudistack-platform-dev/compose.yaml` ([#154](https://github.com/in2workspace/eudistack-platform-dev/pull/154)).

### Known issues

Pre-existing, not introduced by this release, but more exposed now that SSO reuse no longer needs `prompt`. Tracked in `eudistack-platform-dev` `docs/_shared/reference/tech-debt-register.md`:

- **TDG-50 (high)**: the ID Token `sid` claim is the SSO session cookie value, so any client of the tenant can replay it to reuse the user's session while it is alive.
- **TDG-48 (high)**: SSO reuse does not re-check whether the credential was revoked or expired after the QR login (EUD-300 FR-04).
- **TDG-49 (low)**: request objects (JAR) are only signature-checked (`exp`, `aud`, `iss`, `jti` not validated; `state`, `nonce` and PKCE taken from the query).

## [3.3.9] - 2026-10-16

### Added

- **EUD-301 — SD-JWT VC presentations are validated against their schema**: the SD-JWT path now runs the same JSON Schema validation as the JWT path, and a missing mandatory attribute is rejected.

### Changed

- **EUD-301 — Schema resolved by `vct`**: an SD-JWT VC is identified by its `vct` (including aliases such as `urn:es.cgcom:doctorid:1` → `doctorid.sd.1`) instead of being treated as `Unknown` and accepted unvalidated.
- **EUD-301 — Mandatory attributes are only enforced when the DCQL requested them**: a selectively disclosed presentation only carries the requested attributes. Attributes the schema does not declare never invalidate the credential.

## [3.3.8] - 2026-10-05

### Fixed

- **EUD-252 — multi-application SSO did not work with the wallet on another device**: the SSO session was established on the response to `POST /oid4vp/auth-response`, which is made by the wallet, so the `__Secure-sso-<tenant>` cookie landed in the wallet's browser and never in the browser that started the login; the next `prompt=none` from another application got `login_required`. Now: (1) `/oidc/authorize`, only for SSO-enabled tenants, binds the login to the browser with a `__Host-sso-tx` cookie (256-bit, `HttpOnly; Secure; SameSite=Lax; Path=/`, no `Domain`, `Max-Age=600`, reused if the browser already holds one) and stores its SHA-256 in the cached authorization request; (2) the wallet's `POST` no longer emits any cookie: for a bound login it parks the result under a single-use handle (60 s, stored only by its hash) and sends `…/api/login/complete?h=…` over SSE instead of `redirect_uri?code=…`; (3) the new `GET /api/login/complete` consumes the handle, compares the `__Host-sso-tx` hash in constant time and, on match, establishes the SSO session in that browser and redirects to the RP with the code (`Cache-Control: no-store`). Missing cookie, mismatch or different tenant → the code is invalidated (`OAuth2Authorization` + `AuthorizationCodeData`), `SSO_ESTABLISH_FAILED` is audited with `outcome=BINDING_REJECTED` and a `reason`, and the browser is redirected to `redirect_uri?error=access_denied&state=…`. Knowing the public SSE `state` is therefore no longer enough to take over a login. Hardening: (a) the cached authorization request is now written put-if-absent per `state`; a second `/oidc/authorize` reusing an in-flight `state` is rejected as `invalid_request` ("state already in use") on the verifier error page, except the same browser retrying the same client/`redirect_uri` (equal `__Host-sso-tx` binding), which atomically replaces it. The OID4VP nonce now lives in that same entry (`vp_nonce`, the separate `cacheForNonceByState` cache is gone), so request and nonce always come from the same `/authorize` call; (b) the tenant resolved at `/authorize` is stored with the request and the wallet POST through another tenant is rejected (`validation_failed` `TENANT_MISMATCH`, no code issued); (c) a browser-bound login never falls back to sending `redirect_uri?code=` over SSE: if the SSO session can't be prepared (no usable subject, tenant config unreadable, SSO turned off meanwhile) the login is still closed through `/api/login/complete`, which checks the binding and returns the code without an SSO session; if the close step itself can't be offered (no base URL, pending login not stored) the code is revoked, `SSO_ESTABLISH_FAILED` audited and the browser gets `validation_failed` `LOGIN_COMPLETION_UNAVAILABLE`. SSO-disabled tenants get no binding cookie and no close step (the SSE still carries the RP URL), but the duplicate-`state` rejection of (a) applies to them too: since the browser can't be proven, re-sending an `/oidc/authorize` with a `state` still in flight (up to 10 min) is rejected, so RPs must use a fresh high-entropy `state` per request (RFC 6749 §10.10/§10.12). `AuthorizationResponseProcessorService.handleAuthResponse` now returns `AuthResponseResult` and no longer sends the success SSE (`validation_failed` events unchanged); new `revokeAuthorizationCode`. Tests: `CrossDeviceSsoLoginIT` (full cross-device flow with real `/authorize` and code issuance, `prompt=none` reuse, hijack without/with a foreign cookie and non-redeemable code, single use, SSO-disabled tenant, duplicate `state` from another browser / same browser / SSO-disabled tenant, bound login without usable subject), `SsoLoginCompletionWorkflowTest`, `SsoLoginCompletionControllerTest`, `SsoBrowserBindingCookieTest`, `CacheStoreTest` (atomic put/replace, concurrency); adapted `Oid4vpControllerTest`, `CustomErrorResponseHandlerTest`, `CustomAuthorizationRequestConverterTest` (duplicate state), `AuthorizationResponseProcessorServiceImplTest` (tenant mismatch, nonce from the cached request), `AuthorizationRequestBuildWorkflowTest`, `EstablishSsoSessionIT`, `EstablishThenReuseRealLoginPathIT`, `SsoSessionReestablishSupersedesPreviousSessionIT` and `LegacyConvivenciaIT`.

## [3.3.5] - 2026-09-08

### Changed

- **EUD-38 — allowlist de licencias unificada**: `.github/license-policy.json` es ahora la transcripción íntegra de `conv-quality-security-gates.md` §16.1, idéntica en los trece repositorios con gate. Añade `LGPL-2.1-only`, la grafía SPDX vigente del mismo permiso que `LGPL-2.1`, que ya estaba admitido: `logback` 1.5.34 la declara así y el gate la bloqueaba por la grafía, no por la licencia.

### Added

- **EUD-149 — producción-readiness: snapshot de credencial SSO cifrado y persistido, no cacheado en memoria**: sustituye `CacheStore<JsonNode> ssoSessionCredentialCache` (memoria local al proceso, no distribuida entre réplicas — una reutilización que aterrizaba en una réplica distinta a la que estableció la sesión encontraba siempre un cache miss y fallaba en silencio a `login_required`, aunque la fila en Postgres siguiera `ACTIVE` y válida) por una columna `sso_session.credential_snapshot` (`BYTEA`, migración `V8`), cifrada con AES-256-GCM (`AesGcmSsoCredentialCipherAdapter` / `SsoCredentialCipherPort`) usando `tenant`+`sessionId` como AAD. `EstablishSsoSessionWorkflow` cifra y adjunta el snapshot a `SsoSession` antes de `save()` (misma fila/transacción); `ReuseSsoSessionWorkflowImpl` lo descifra al reutilizar. La clave (`VERIFIER_SSO_CREDENTIAL_ENCRYPTION_KEY`, base64 de 32 bytes) debe ser la MISMA en toda réplica que comparta la BD de un tenant — vacía en dev genera una efímera por proceso (solo instancia única, documentado). Tests: `AesGcmSsoCredentialCipherAdapterTest` (10 casos: round-trip, IV no determinista, clave/tenant/sessionId incorrectos, ciphertext manipulado, clave ausente/inválida), `SsoCredentialSnapshotMultiInstanceIT` (establece en una instancia, reutiliza en otra completamente separada — sin ningún objeto ni caché compartidos — verificando `ALLOWED` con clave compartida y fail-closed a `LOGIN_REQUIRED` con clave distinta).

- **EUD-149 — FR-21/AC-09: autenticación fresca forzada por `max_age`**: `CustomAuthorizationRequestConverter` ahora parsea el parámetro OIDC `max_age` (segundos, entero no negativo; ausente o inválido se ignora) y lo propaga vía el nuevo campo `AuthorizationContext.maxAge`. En la rama de reutilización silenciosa SSO (`prompt=none`), `ReuseSsoSessionWorkflowImpl` pasa ese valor a `TenantSsoPolicy.evaluate(...)`, que devuelve el nuevo `ReuseDecision.REJECT_MAX_AGE` cuando la sesión sigue `ACTIVE` y dentro del TTL absoluto pero es más antigua que lo que el cliente exige explícitamente — se mapea a `login_required` igual que `REJECT_SESSION`, pero queda auditable por separado (`outcome=REJECT_MAX_AGE`). `prompt=login` seguía cubierto implícitamente (salta la rama de reutilización por completo) y no cambia. Tests: `TenantSsoPolicyTest` (4 casos nuevos), `ReuseSsoSessionIT` (2 casos HTTP end-to-end).

- **EUD-220 — SBOM CycloneDX and License Gate**: Added CycloneDX 1.6 SBOM generation (`cyclonedxBom`), CI license compliance gate (`license-gate.yml`), and automated SBOM asset attachment to GitHub Releases. The evaluator is vendored at `.github/scripts/license-gate.mjs` with its own `node --test` suite, which the gate workflow runs before evaluating anything: this repository verifies itself without depending on any other one. Free-text upstream license names resolve through a reviewed SPDX equivalence table instead of piling up as expiring exceptions, and the `CODEOWNERS` rules that protect the policy, the exception register and the evaluator sit at the END of the file, because GitHub applies the last matching pattern.

- **CI — Dependabot para el control de composición de software (SCA)**
  - Configuración de actualizaciones de seguridad para `gradle`, `github-actions` y las imágenes base de Docker, alineada con `eudistack-core-issuer`. Complementa el escaneo Trivy que ya corre en `pr.yml`: Trivy detecta, Dependabot propone el arreglo.

### Removed

- **EUD-219 — Removal of GPL-3.0 dependency**: the `io.github.novacrypto:Base58` dependency (GPL-3.0 license) has been removed and replaced with a custom `Base58Codec` implementation.
- **Removal of JitPack**: the JitPack repository has been removed from the build configuration, as it is not required for any remaining dependencies.

- **OTLP log export to OpenObserve**: logs now flow through the same OTel Collector pipeline already used for traces/metrics, so the `business.credential.verified` events added below (and every other INFO+ log line) become queryable by SQL in OpenObserve instead of living only as plain text in CloudWatch. New `MaskingOpenTelemetryAppender` (`shared/config`, extends `io.opentelemetry.instrumentation.logback.appender.v1_0.OpenTelemetryAppender`) wraps every `ILoggingEvent` (`DelegatingLoggingEvent`, new) to mask the rendered message and every MDC value through `MaskingPatternLayout.applyMasking` before export — the OTel appender reads the raw event, bypassing the `MaskingPatternLayout` the console appender uses, so redaction has to happen here or JWTs/emails/tokens would reach OpenObserve unmasked. MDC values are re-assembled as `"key=value"` before masking, because `MaskingPatternLayout`'s sensitive-key patterns (`tx_code`, `access_token`, `password`, `secret`, …) only fire when key and value appear together in one string — an MDC map hands them over as separate entries. `applyMasking` widened from `private` to package-private to be reusable rather than duplicated (this is PII/secret redaction in an eIDAS product; two copies would drift). New `OpenTelemetryAppenderInitializer` (`@Component implements InitializingBean`) calls `OpenTelemetryAppender.install(openTelemetry)` on startup — Logback initializes before the Spring context, so the appender has no SDK to export to until this runs. Wired via `management.otlp.logging.{endpoint,transport,export.enabled}` (new `MANAGEMENT_OTLP_LOGGING_EXPORT_ENABLED`/`MANAGEMENT_OTLP_LOGGING_TRANSPORT` env vars, defaulting to off so local runs/tests never attempt export), reusing the existing `OTEL_COLLECTOR_GRPC_URL` — no new SSM parameter, IAM change, or security group rule needed. New `OTLP` appender in `logback-spring.xml`, referenced from `<root>` and from both `additivity="false"` loggers in the dormant `prod,stg` `springProfile` block (so it doesn't silently stop receiving Spring Security/Nimbus logs if that profile is ever activated), gated at INFO via a `ThresholdFilter` — STG runs `es.in2.vcverifier` and Spring Security at DEBUG, and shipping that volume to OpenObserve is pure S3 cost with no signal. Not affected by the existing `SuppressEndpointLogFilter` turboFilter: that filter only denies DEBUG-level `/health`/`/.well-known` noise, already excluded by the `ThresholdFilter`. Tests: `MaskingOpenTelemetryAppenderTest` (new), covering JWT/email masking in the message, key-name-only secrets in MDC (validates the key=value re-assembly), non-sensitive MDC passthrough, and `getArgumentArray()` nulled out so no downstream consumer re-renders the unmasked original.
- **Business event log for verified credentials**: new `CredentialVerificationLogger` (domain port `CredentialVerificationLoggerPort` in `verifier/domain/port` + impl `CredentialVerificationLogger` in `verifier/infrastructure/logging`, following the same port/adapter split as `SsoMetricsPort`) logs one line per verification outcome — `event=business.credential.verified tenant=<tenant> configurationId=<id> outcome=ok|error` (`errorType=<SimpleName>` added on failure). Tenant is resolved from the servlet request context (`TenantDomainFilter.getCurrentTenant`), with `unknown` as fallback for tenant/configurationId, matching the previous counter's semantics.
  - Logged at the two flows that actually verify a credential: `AuthorizationResponseProcessorServiceImpl.handleAuthResponse` (OID4VP `/oid4vp/auth-response`, the wallet path) and `ClientCredentialsValidationWorkflow.validateClientCredentialsGrant` (M2M `client_credentials` grant with a VP inside the `client_assertion`).
  - In the OID4VP flow the `configuration_id` is only known once the credential schema dispatcher's decision is resolved; a `verificationLogged` flag + `finally` guarantees exactly one log line per call, and failures that happen *after* a successful verification (unregistered client, persistence, SSE) are correctly **not** double-logged as verification errors — pre-dispatch failures fall back to `configurationId=unknown` since the wallet-asserted type cannot be trusted before signature verification passes.
  - **Replaces** the previous Micrometer counter `business.credential.verified` (finding H-06 of the verifier observability review) — the port `CredentialVerificationMetricsPort` and adapter `CredentialVerificationMetricsRecorder` (`verifier/infrastructure/metrics`), along with its `AtomicBoolean` one-shot failure-log guard, are removed; a plain `log.info`/`log.warn` call cannot throw the way `MeterRegistry.counter(...)` could on a meter-type collision. `dome_verifier_dispatcher_total`, `verifier_sso_established_total`, `dome_verifier_dispatcher_duration_ms` and `http.server.requests` are unaffected.
  - Tests: `CredentialVerificationLoggerTest` (new, Logback `ListAppender`: event/tenant/outcome/errorType content, `unknown` fallbacks), `AuthorizationResponseProcessorServiceImplTest` and `ClientCredentialsValidationWorkflowTest` (`verify()` on the mocked `CredentialVerificationLoggerPort` instead of counter assertions).

### Fixed

- **Uncontrolled OIDC logout exposed a raw JSON error to the browser**: when the standard `id_token_hint`/`post_logout_redirect_uri` validation of `GET/POST /oidc/logout` rejected a request (e.g. an expired `id_token_hint` after a session timeout), the response was the raw `OAuth2Error` JSON body instead of a guided screen. `SsoSessionLogoutFailureHandler` now resolves the requesting client via the `client_id` parameter and, when it has a `loginPageUri` configured, redirects there with `?error=session_expired` instead of exposing the error; clients without a configured login page keep the previous behavior unchanged. Tests: `SsoSessionLogoutFailureHandlerTest` (new, unit) and a new case in `SingleLogoutValidationIT`.
- **EUD-149 — `perf/verifier-sso.js` never actually measured SSO establishment overhead (NFR-P-149-02)**: `measureEstablishOverhead()` and `default()` passed `state`/`vp_token` as the 3rd argument (`params`) of `http.post`, which in k6's API is for headers/tags/redirects — never the request body. Those form fields were silently never sent, so the server rejected every request with a `500` (`MissingServletRequestParameterException`) before reaching any SSO/OID4VP logic; the recorded p95 measured the cost of rejecting an invalid request, not of establishing a session. Fixed by building a real `application/x-www-form-urlencoded` body (2nd argument) in both functions.
- **`SsoSessionJdbcRepository` silently broke schema-per-tenant isolation (tech debt)**: every method opened its JDBC connection with `autoCommit=true`, so `SET LOCAL search_path`/`statement_timeout` reverted before the business statement ran — reads/writes could silently fall back to the connection's default schema instead of the tenant's. Extracted a shared `inTransaction(tenant, op)` helper (`setAutoCommit(false)` + explicit `commit()`/`rollback()`) and applied it to all 9 affected methods (`save`, `findActiveByTenantAndHolder`, `findActiveById`, `findById`, `updateLastUsedAt`, `supersedeActive`, `terminateActive`, `findClientsBySession`, `recordClientActivity`); `revokeAllByTenant` (already fixed inline in a prior PR) was migrated onto the same shared helper to remove duplication. `save()`'s supersede-and-retry-on-unique-violation path now runs inside the same transaction/connection instead of opening a second one, closing an atomicity gap between the two statements. Existing per-method fail-open/fail-closed/best-effort exception semantics preserved. Tests: `SsoSessionJdbcRepositoryTest` (new, unit, Mockito — commit/rollback ordering and the single-connection supersede+retry path).
- **EUD-149 — code review follow-ups (W1/W2/W3/B2)**:
  - **[W1] Ephemeral AES key opaquely broke multi-replica reuse**: `AesGcmSsoCredentialCipherAdapter` now fails fast at startup (`IllegalStateException`, refuses to start) when `VERIFIER_SSO_CREDENTIAL_ENCRYPTION_KEY` is unset **and** at least one tenant has `ssoEnabled=true` — new `TenantSsoConfigPort.hasAnyTenantSsoEnabled()`. Still falls back to a per-process ephemeral key (with the existing loud warning) when no tenant has SSO active, so dev/test environments that never exercise the flag keep working. Local `eudistack-platform-dev` compose and `application-test.yaml` now set a fixed key, since the classpath `sso-config.yaml`/local tenants have SSO enabled and would otherwise fail to start.
  - **[W2] Fail-open on credential-snapshot encryption failure (ES-02)**: `EstablishSsoSessionWorkflow.attachCredentialSnapshot` no longer swallows a missing `credentialJson` or an `encrypt()` failure — both now throw and are caught by the same fail-closed path already used for persistence failures (`SSO_PERSIST_ERROR`, no session, no cookie), instead of silently persisting a session + cookie backed by no usable snapshot.
  - **[W3] `max_age` with no ceiling could 500 instead of `login_required`**: `Long.MAX_VALUE` (or anything above the 24h max absolute TTL) overflowed `Instant.plusSeconds` in `TenantSsoPolicy`. `CustomAuthorizationRequestConverter.parseMaxAge` now rejects (logs + ignores, same as a negative value) anything above `SsoTtlRange.MAX_ABSOLUTE`; `TenantSsoPolicy.evaluate` also catches the overflow defensively and resolves to `REJECT_MAX_AGE` for any future caller that skips that cap.
  - **[B2] Partial `sub` leak in audit events (AC-10/NFR-S-149-01)**: `SsoSessionAuthenticationSuccessHandler` published its own `SSO_SESSION_ESTABLISHED`/`SSO_ESTABLISH_FAILED` events using the raw `sub` (`SsoAuditAdapter.prefix()` truncates `holderHash` for the `holderHashPrefix` log field without re-hashing it). The handler now hashes it once via `HashingService` before every audit publish, and no longer publishes a duplicate `SSO_SESSION_ESTABLISHED` on success — `EstablishSsoSessionWorkflow` already publishes the correctly-hashed one in the same transaction as the persisted row.
  - **[B1] Verified, not a defect**: re-reviewed the claim that `Oid4vpController.buildSsoAuthentication` never populates `credentialJson` — `handleAuthResponse` returns `JsonNode` (not `void`) and is already captured and forwarded (present since `24108c6`, pre-dating this Story). Added `EstablishThenReuseRealLoginPathIT` (new), the first IT to exercise the real `POST /oid4vp/auth-response` entry point end-to-end (no JDBC-seeded snapshot): asserts `credential_snapshot IS NOT NULL` after a real establishment, then a `prompt=none` reuse issues a real `code=`.
  - Tests: `EstablishSsoSessionWorkflow_CredentialSnapshotTest`, `SsoSessionAuthenticationSuccessHandlerTest`, `TenantSsoPolicyTest`, `CustomAuthorizationRequestConverterTest`, `AesGcmSsoCredentialCipherAdapterTest` (updated for the new fail-fast constructor dependency), `EstablishThenReuseRealLoginPathIT` (new).

## [3.3.2] - 2026-08-03

### Added

- **US-06 — Single Logout intra-tenant iniciado desde un aplicativo (EUDISTACK-551)**: `GET/POST /oidc/logout` invalida la sesión SSO del Holder (`ACTIVE → TERMINATED`, transición idempotente por rows-affected) y notifica el cierre al resto de aplicativos vivos del tenant vía OIDC Back-Channel Logout 1.0 (FR-11, FR-12, FR-13, FR-14). Nuevos componentes: `TerminateSsoSessionWorkflow` (enganchado tras la validación estándar del RP-Initiated Logout de Spring AS mediante un `LogoutHandler`/`LogoutSuccessHandler` compuesto, AD-1 — nunca sustituye ni reimplementa esa validación anti open-redirect), `LogoutTokenFactory` (construye el `logout_token` JWT: `iss`, `aud=client_id`, `sid`, `iat`, `exp`, `jti`, `events`, sin `nonce`, firmado ES256 con `typ=logout+jwt`), `BackChannelLogoutDispatcher` (dispatch asíncrono en pool acotado dedicado, AD-2 — la redirección de post-logout al iniciador no depende del número ni latencia de los callees, NFR-P-551-01; retry con backoff exponencial 3× + jitter, circuit breaker per `client_id` a los 5 fallos consecutivos/60s, deduplicación por `(sid, client_id)`). Invalidación local transaccional confirmada antes de planificar el dispatch (AD-3, ventana 0, NFR-S-03) — un fallo de persistencia es fail-closed (ES-04: no se despacha nada, la sesión permanece `ACTIVE`). Origen del `backchannel_logout_uri` por callee: `RegisteredClient`/`ClientSettings` (fuente primaria) con fallback a `TenantSsoConfig.eligibleClients[].backchannelLogoutUri` (AD-4) — ambas fuentes validadas con `SafeUrlValidator` (SEC-14: rechaza esquemas no-HTTPS y rangos privados/loopback/link-local/metadata de nube; una URI rechazada se trata como ausente, `backchannel_skipped`), y con enforcement HTTPS adicional en el registro estático (`ClientLoaderConfig`). Cálculo de callees vía la nueva tabla `sso_session_client` (rastreo de actividad por aplicativo, ADR-108/AD-5, migración `V6`) poblada aditivamente por `EstablishSsoSessionWorkflow` (US-02) y `ReuseSsoSessionWorkflowImpl` (US-03) — retrofit aditivo, ninguna Story `Done` se reabre. El `id_token` emitido en establecimiento/reutilización de sesión ahora estampa el claim `sid = sso_session.id` cuando el tenant tiene SSO habilitado y existe sesión `ACTIVE` (`TokenGenerationWorkflow.buildIdToken`, AD-6/ADR-109) — condición necesaria para que el RP pueda correlacionar el `logout_token` recibido con su propia sesión, verificada end-to-end contra una fila real de `sso_session` (Testcontainers Postgres). Convivencia legacy garantizada (AC-05, NFR-M-01): sin sesión SSO o con `verifier.sso.enabled=false`, el logout se comporta exactamente igual que el RP-Initiated Logout estándar preexistente. Auditoría (AC-06, NFR-O-01): `sso_logout_initiated` (con `holder_hash` de la sesión terminada), `backchannel_delivered`, `backchannel_failed`, `backchannel_skipped`, `sso_logout_rejected`, `sso_logout_store_error` — cada evento lleva un `outcome` de un conjunto cerrado de literales (`success`/`error`/`skipped`/`noop`/`rejected`) y, cuando aplica, un `reason` descriptivo separado (p. ej. `no_backchannel_uri`, `timeout`, `circuit_open`, `invalid_id_token_hint`, `unregistered_redirect_uri`); ninguno incluye el `sub` en claro (NFR-S-551-01) ni el `session_id`/`holder_hash` completos (NFR-S-551-02, solo prefijo de 8 caracteres). Migración `V7` añade `terminated_at` a `sso_session`. ACs cubiertos: AC-01..AC-06, EC-01..EC-03, ES-01..ES-04, NFR-S-551-01, NFR-S-551-02, NFR-P-551-01.

### Fixed

- **SSO reuse (US-03, EUDISTACK-548) never completed the authorization flow**: `ReuseSsoSessionWorkflowImpl.reuse()` correctly computed `ALLOWED` and published `SSO_SESSION_REUSED`, but `CustomAuthorizationRequestConverter` never acted on it, always falling through to a fresh OID4VP/QR challenge. `ALLOWED` now issues a real authorization code directly from a credential-claims snapshot captured at session establishment (new `cacheStoreForSsoSessionCredential`, fails closed to `LOGIN_REQUIRED` on cache miss) — no VP is re-presented on reuse. Validates `redirect_uri` against the requesting client's registered redirect URIs before issuing (security fix from review; fails closed on mismatch). Restores an `OAuth2AuthorizationRequest` attribute dropped by the same refactor that Spring Authorization Server's own stock `OAuth2AuthorizationCodeAuthenticationProvider` reads internally for PKCE validation — its absence broke every login (not just reuse) with a raw NPE / `403` on `POST /oidc/token`. Also hardens ID token handling in the SSO flow (`TokenGenerationWorkflow`, `CustomAuthenticationProvider`).
- **Concurrent logins/SSO-reuse of the same client silently overwrote each other's authorization**: `OAuth2Authorization.id()` was set to `registeredClient.getId()` — a value fixed per client, identical across every login of that client. `InMemoryOAuth2AuthorizationService` indexes authorizations by `id()`, so a second tab/session's login (or SSO reuse) clobbered the first's authorization (and its `id_token`), silently breaking that earlier tab's later token exchange or logout. Fixed with a random `UUID` per authorization.
- **RP-Initiated Logout intermittently threw an NPE ("random" failure)**: `ClientLoaderConfig.refreshClients()` (scheduled every 5 min) assigned a fresh random UUID to every `RegisteredClient.id()` on each reload, while `OAuth2Authorization` records (in-memory, no expiry) captured that id as `registeredClientId` at token-issuance time — orphaning it as soon as one refresh happened after login. Spring's RP-Initiated Logout provider then received a `null` `RegisteredClient` and NPE'd on `getClientId()`. Fixed by using the already-unique, stable `clientId` as the internal id instead of a random UUID per reload.

## [3.3.1] - 2026-07-29

### Added

**EUD-156 — US-03: Verifier rejects non-machine or untrusted credentials in a traceable manner**:
- New domain exception InvalidProofOfPossessionException (oauth2/domain/exception): clearly flags that the client_assertion (private_key_jwt) of an M2M client fails to prove key possession (invalid signature, incorrect iss/sub/aud, expired exp, or already consumed/replay jti).
- ClientCredentialsValidationWorkflow now throws InvalidProofOfPossessionException instead of a generic IllegalArgumentException when verifyClientAssertionJWTClaims returns false, preserving the existing check order (type eligibility → proof of possession → presentation validation).
- CustomTokenRequestConverter explicitly catches InvalidProofOfPossessionException and IssuerNotAuthorizedException (the latter already existed, now audited) prior to the generic catch, publishing two new audit reason values: invalid_proof_of_possession and issuer_not_trusted. Both cases continue to return only invalid_client to the Relying Party (without error_description/error_uri).
- With this, the 3 M2M failure types explicitly specified in the SRS (invalid proof of possession, non-machine credential, untrusted issuer) are fully auditable with mutually distinguishable reasons, without leaking details to the Relying Party.
- Test coverage: unit (ClientCredentialsValidationWorkflowTest, CustomTokenRequestConverterTest, OAuth2ErrorTranslatorTest) and end-to-end integration against /oidc/token (M2MRejectionIT, new) covering all 3 rejection types, deterministic precedence, binary verdict, 100% audit coverage, and no regression for pre-registered clients.
- Token tag in metrics.

## [3.2.2] - 2026-07-15

### Fixed
**EUD-155 — Two critical M2M gaps found during real end-to-end stg validation, not caught by 3.2.1**:
- **Security bypass via Spring's built-in provider**: the unregistered-client placeholder (`UnregisteredM2MClientAuthenticationProvider`) declared `AuthorizationGrantType.CLIENT_CREDENTIALS`. Spring's `OAuth2ClientAuthenticationConfigurer`/`OAuth2TokenEndpointConfigurer` *append* custom providers to Spring's own internal list rather than replacing it, so the built-in `OAuth2ClientCredentialsAuthenticationProvider` remained in the chain and could independently mint a fully valid access token for the placeholder — bypassing every credential/tenant check `CustomAuthenticationProvider` performs. Fixed by giving the placeholder a bogus, non-standard grant type (`urn:eudistack:oauth:grant-type:unregistered-vc-placeholder`) that no built-in provider recognizes, so only our own validation can ever produce a token.
- **Wrong field used for tenant derivation**: `CustomAuthenticationProvider` derived the authorized tenant from `credentialSubject.mandate.mandator.organizationIdentifier` — the mandator's fiscal/VAT identifier, never a tenant slug. This both rejected legitimate credentials (any real `organizationIdentifier` fails to match a tenant slug like `sandbox`/`dome`) and, in principle, could accept ones with a coincidentally matching value. Fixed to read `credentialSubject.mandate.power[].domain` instead — the field already used for tenant-scoped authorization elsewhere in the platform (`PolicyContextFactory.resolveTenantAdmin` in the Issuer), matching any power whose domain equals the request tenant.

## [3.2.1] - 2026-07-09

### Changed
**EUD-155 — Hardened M2M without pre-registration**: The client_credentials fallback for non-pre-registered machines (CustomAuthenticationProvider) is now reachable end-to-end, with the remaining gaps closed in 3.2.2 above.
- Fail-closed tenant isolation in both directions (credential and request) — the credential-side field used was corrected in 3.2.2.
- Structured auditing for every attempt, whether accepted or rejected.
- Standard OAuth2 errors, avoiding internal information leakage.
- New client authentication step in Spring Security: requests without pre-registration are now successfully validated (previously, they were rejected with an empty 401) — the placeholder client's grant type was hardened against a bypass in 3.2.2.
- Zero impact on already pre-registered clients.

## [3.2.0] - 2026-07-08

### Added - 2026-07-14

- **SSO audit & observability per tenant (US-07)**: completes the FR-13 audit event catalog with the lifecycle events `SSO_SESSION_EXPIRED`, `SSO_LOGOUT_INITIATED` and `SSO_BACKCHANNEL_DELIVERED` plus an optional `reason` field (backward-compatible, nullable). Adds FR-16 functional metrics via a domain `SsoMetricsPort` + `SsoMetricsRecorder` (Micrometer): `verifier_sso_reuse_total{tenant,client_id}`, `verifier_sso_oid4vp_avoided_total{tenant}` and `verifier_sso_established_total{tenant}`, exposed per tenant through the new admin endpoint `GET /tenant/sso/metrics` (scoped to the authenticated tenant, fail-closed cross-tenant) with the reuse ratio (division-by-zero guarded). The establish/reuse workflows are instrumented and `SsoAuditAdapter` is hardened to best-effort: emission never propagates a failure to the business flow (ES-01), applies explicit defaults + an anomaly marker on missing mandatory fields (ES-04), and keeps the `sub`/session-id PII redacted for the whole catalog (AC-06). Audit and metric emission are non-blocking (AD-1).
### Fixed - 2026-07-15

- **CGCOM — VCT rename `doctorid.sd.1` → `urn:es.cgcom:doctorid:1`**: updated `credential-configuration-id` in `application.yaml` to the canonical URN-based VCT, aligning with the DoctorID issuer and the CGCOM verifier DCQL profiles / trusted-issuers configuration.

### Added - 2026-07-13

- **SSO emergency cut per tenant (US-09)**: new admin endpoint + `RevokeTenantSessionsWorkflow` that revokes every active SSO session of a tenant in a single call, driven by `SsoSessionRepositoryPort.revokeAllByTenant(tenantId)`. Emits an `EMERGENCY_REVOKE` audit event (`event=sso_emergency_revoke`) with `count_revoked`, `correlation_id` and outcome (`success` / `failure`); on repository error the transaction is rolled back, a `failure` audit is still emitted, and a `TenantRevocationException` is raised.
- Observability configuration with OTLP exporter and Micrometer metrics

### Changed - 2026-07-13

- **`vc` claim in the access token is now always a nested JSON object**: previously `JwsAccessTokenBuilder` only emitted `vc` as a
  JSON object when the credential's schema profile had `wrap_vc_in_access_token: true`; otherwise it emitted a **stringified**
  (escaped) JSON. Since no schema profile in the codebase set that flag (it defaulted to `false`), **both legacy (`LEGACY_V1_1`) and
  bumped (`BUMPED_V2_0`) credentials were emitted as a string** in practice — the object form only ever appeared in tests that set
  the flag manually. The builder now serializes `vc` as an object unconditionally, so consumers never need a second `JSON.parse`.
  **Breaking change** for relying parties that parsed the `vc` claim as a string.

### Removed - 2026-07-13

- **`wrap_vc_in_access_token` schema-profile flag removed**: it was a second, redundant legacy/bumped classifier (the authoritative
  source is `verifier.dispatch.rules[].format` in `application.yaml`) whose only effect — the `vc` string-vs-object shape — no longer
  exists now that `vc` is always an object. Removed from `SchemaProfile`, `ReaderResult`, `LocalSchemaProfileRegistry`, and the
  profile JSON schema. It never influenced the `dome.legacy-read-enabled` / `bumped-read-enabled` sunset gating, which is driven
  exclusively by the dispatch-rules catalog — gating behaviour is unchanged.
- **`DispatchDecision` removed from `BuildContext`**: the token-build path only ever read `credentialConfigurationId` from it, so
  `BuildContext` now carries that `String` directly. `TokenGenerationWorkflow` no longer fabricates a synthetic `DispatchDecision`
  (its two `issueAccessToken` overloads are collapsed into one) and no longer depends on `SchemaProfileRegistry`. `DispatchDecision`
  remains the return type of the dispatcher (`CredentialSchemaDispatcher`) and its OID4VP / M2M consumers.
- **Dead `CredentialReader` layer removed**: `CredentialReader` (SPI), `LegacyCredentialReader`, `BumpedCredentialReader` and
  `ReaderResult` were `@Component` beans that were never injected or invoked anywhere in production — the token-build path goes
  straight from the dispatched credential to `JwsAccessTokenBuilder`. Removed together with their unit tests; the `dualformat`
  flow tests were reworked to exercise the real dispatcher + token builder without the reader indirection.

## [3.2.1] - 2026-07-09

### Changed
**EUD-155 — Hardened M2M without pre-registration**: The client_credentials fallback for non-pre-registered machines (CustomAuthenticationProvider) is now secure and reachable end-to-end. 
- Fail-closed tenant isolation in both directions (credential and request).
- Structured auditing for every attempt, whether accepted or rejected.
- Standard OAuth2 errors, avoiding internal information leakage.
- New client authentication step in Spring Security: requests without pre-registration are now successfully validated (previously, they were rejected with an empty 401).
- Zero impact on already pre-registered clients.

## [3.2.0] - 2026-07-08

## Fixed - 2026-07-09
- **`client_assertion` `aud` rejected during `private_key_jwt` client authentication (authorization_code / refresh_token flows)**: after
  `server.servlet.context-path=/verifier` was introduced (3.1.0), the issuer the Authorization Server derives dynamically from the request (issuer  
  not pinned, to support multi-tenant subdomains) started including the `/verifier` prefix. Spring's default `JwtClientAssertionDecoderFactory` only
  accepts `aud` values derived from that issuer (`https://host/verifier[/oidc/token]`), but legacy clients still point at the clean public URL      
  (without `/verifier`) and sign the `client_assertion` with that audience — causing `invalid_client: The aud claim is not valid` when exchanging   
  the code at `POST /oidc/token`. A custom `JwtClientAssertionDecoderFactory` is now registered via
  `OAuth2AuthorizationServerConfigurer.clientAuthentication(...)` on the `JwtClientAssertionAuthenticationProvider`, with a
  `ClientAssertionJwtValidatorFactory` that mirrors Spring's default validation (`iss`/`sub`/`exp`/signature unchanged) and replaces only the `aud`
  check with `ClientAssertionAudienceValidator`: it accepts the audience **with and without** the servlet context-path (derived dynamically from the
  request, `/verifier` not hardcoded), preserving per-host isolation (multi-tenant) and still rejecting foreign hosts. Adds a `received` vs
  `expected` log (DEBUG on success, WARN on failure) that did not exist before. Legacy clients no longer need to change their URL.
- **Same `aud` tolerance extended to the M2M (`client_credentials`) flow**: `ClientAssertionValidationServiceImpl.validateAudience` validated     
  `aud` with an exact `equals` against `backendConfig.getUrl()` (which now includes `/verifier`), so a legacy M2M client sending the clean URL would
  have failed too. It is replaced by a set of accepted audiences (canonical URL with and without the context-path, derived from the request),       
  consistent with the authorization_code validator. Foreign-host rejection and the strict `iss`/`sub`/`jti`/`exp` validation are preserved.

### Added 2026-07-06

- **US-08 — Legacy application coexistence on the Verifier IdP (EUDISTACK-553)**: 0 regressions for non-migrated tenants/applications during the transition to SSO (FR-14, NFR-M-01). Legacy tenant (`sso.enabled=false` or no `tenant_sso` entry) → fail-closed without creating a session or cookie; `prompt=none` on a legacy tenant → `error=login_required` to the `redirect_uri` (no QR render, residual SSO cookie ignored, no `code`/`id_token`). Coexistence verification suite: `EstablishSsoSessionWorkflow_SsoDisabledTest`/`_ConfigAbsentTest` (guard unit tests), `LegacyConvivenciaIT` (SSO+legacy coexistence and flag flip) and `PromptNoneLegacyIT` (AC-03/ES-02). ACs covered: AC-01..AC-03, EC-01..EC-02, ES-01..ES-02, NFR-S-553-01, NFR-S-553-02.

### Changed - 2026-07-08

- **`sso-config.yaml`: example `rootDomain` values replaced with real domains**: the placeholder values (`*.example.com`) for tenants `sandbox`, `cgcom`, `kpmg`, `dome` and `platform` are replaced with the real root domains (`*.stg.eudistack.net` and, for `dome`, `dome-marketplace-lcl.org`) used by the per-tenant SSO catalog (EUDISTACK-550 US-05).

### Added
- **EUDISTACK-546**: 
- US-01: Custom domain operativo per tenant en el Verifier IdP
- US-02: Sesión SSO establecida tras presentación OID4VP exitosa
- US-03: Reutilización silenciosa de la sesión SSO en aplicativos adicionales
- **US-05 — Catálogo per tenant de aplicativos elegibles para SSO (EUDISTACK-550)**: Catálogo de clientes elegibles para reutilización silenciosa de sesión SSO por tenant (FR-09, FR-10, FR-14). Nuevos componentes de dominio: `SsoEligibleClient` (value object con normalización trim canónica, EC-04), `TenantSsoCatalog` (value object agrupador con fail-closed AC-03: `contains()` devuelve false si el catálogo está vacío o el clientId no figura). Política AD-2: `TenantSsoPolicy.evaluate(6 params)` evalúa tres condiciones AND en orden estricto — (1) cliente registrado en el servidor OAuth (REJECT_SESSION si falla), (2) sesión vigente según TTL absoluto (REJECT_SESSION si falla), (3) cliente en el catálogo SSO del tenant (REJECT_CATALOG → interaction_required si falla). API de administración: `TenantSsoCatalogAdminController` con endpoints `GET/POST/DELETE /tenant/sso/eligible-clients` protegidos por sesión autenticada (AD-3); validación cross-tenant ES-03 (401 si no hay contexto de tenant, 403 si el tenant de la sesión autenticada difiere del tenant de la solicitud). Persistencia AD-1: alta/baja escriben sobre el fichero YAML/EFS (`TenantSsoConfigYamlAdapter` implementa `SsoCatalogRepositoryPort`) y refrescan el caché en memoria; la decisión de reuse lee del mismo caché. Auditoría NFR-O-01: `SSO_CATALOG_CLIENT_ADDED`/`SSO_CATALOG_CLIENT_REMOVED` emitidos en cada operación. ACs cubiertos: AC-01..AC-05, EC-01..EC-04, ES-01..ES-03, NFR-S-550-01, NFR-P-550-01.
- **US-04 — TTL de sesión SSO configurable per tenant (EUDISTACK-549)**: TTL de sesión SSO configurable por dimensión per tenant (FR-07) con valor por defecto de sistema (FR-08, default ADR-106: 8h absoluto / 30min idle). Nuevos componentes de dominio: `SsoTtlRange` (constantes canónicas ADR-106 — rango absoluto [1h, 24h], idle [5min, 60min], defaults 8h/30min), `SsoSessionTtl` (value object inmutable que encapsula el par absolute+idle validado en construcción), `TenantSsoTtlPolicy` (servicio de dominio con `validate(absolute, idle)` — rangos cerrados inclusivos, log estructurado de rechazo por dimensión — y `resolve(overrideAbsolute, overrideIdle)` — override por dimensión independiente con cap idle≤absolute). Extensiones: `SsoSession.isValid(now, idleTtl)` (criterio combinado `now < expiresAt AND now − lastUsedAt ≤ idleTtl`), `TenantSsoConfigPort.resolveTtl(tenant)`, `TenantSsoConfigYamlAdapter` (parseo de campos `ttlAbsolute`/`ttlIdle` en YAML per tenant, fail-safe a última config válida ante fallo de lectura ES-02, aislamiento per-tenant de valores mal formados ES-01), `EstablishSsoSessionWorkflow` (fija `expiresAt` desde TTL resuelto) y `ReuseSsoSessionWorkflowImpl` (evalúa `isValid` con TTL idle vigente en config). ACs cubiertos: AC-01..AC-05, EC-01..EC-03, ES-01..ES-02, NFR-S-549-01, NFR-P-549-01.

### Changed - 2026-07-06

- **Redirect/CORS origin allowlisting hardened (SEC-S7 follow-up)**: `CustomErrorResponseHandler.isAllowedRedirectUri` ya no confía en el origen del propio verifier derivado dinámicamente de `BackendConfig.getUrl()` (que a su vez resolvía el Host de la request vía `ForwardedHeaderFilter`). Nuevo campo `verifier.backend.additional-urls` (`BackendProperties.additionalUrls`, opcional, `List<String>`) modela explícitamente los dominios alias del verifier (SSO multi-tenant/multi-app), separado de `verifier.backend.url` (que sigue siendo el `String` canónico usado como `iss`/audiencia/`response_uri` — sin ambigüedad de "cuál es el principal"). `BackendConfig.getAllUrls()` devuelve `url` seguido de `additionalUrls`; el nuevo `BackendConfig.getTrustedVerifierOrigins()` normaliza ese conjunto completo como orígenes confiables para los redirects propios del verifier — estático y configurable, sin depender de qué Host reenvíe el proxy. Nueva utilidad `OriginNormalizer` normaliza scheme/host (minúsculas, puerto por defecto omitido, comparación de scheme case-insensitive) en las tres comparaciones de origen existentes (`ClientLoaderConfig`, `CustomErrorResponseHandler`, y el matching de `redirect_uri` en `CustomAuthorizationRequestConverter.validateRedirectUri`), evitando rechazos por diferencias puramente sintácticas (RFC 3986 §3.1/§3.2.2) sin relajar la comparación exacta de path/query en `redirect_uri`.

### Fixed - 2026-07-06

- **`CustomErrorResponseHandlerTest` desalineado tras merge de `main`**: el stub `backendConfig.getStaticUrl()` no se correspondía con el método realmente invocado por `CustomErrorResponseHandler.isAllowedRedirectUri()` (`backendConfig.getUrl()`), causando `WantedButNotInvoked` en `testOnAuthenticationFailure_WithVerifierOwnOrigin_ShouldRedirect` y `testOnAuthenticationFailure_WithVerifierOwnOriginErrorPage_ShouldRedirect`. Corregido el stub para apuntar a `getUrl()`.
- **`CryptographicBindingValidatorTest` con stub incompleto**: `validateCryptographicBinding_allStrategiesMiss_throwsInvalidScopeException` no stubaba `getClaim("vc")`, dependiendo de que el `catch` interno de `extractMandateeIdFromVc` absorbiera el `PotentialStubbingProblem` de Mockito. Añadido el stub explícito para eliminar la fragilidad del test.

### Added - 2026-06-22

- **DOME legacy `PlainListEntity` revocation skip**: `VpServiceImpl.validateCredentialNotRevoked` short-circuits to `not revoked` (WARN log) when `credentialStatus.type == "PlainListEntity"`. Resolves the previous `Unsupported credentialStatus.type` exception that broke OID4VP login for DOME legacy credentials, whose revocation lists are plain JSON arrays of `{ "nonce": "<id>" }` (no JWT, no signature) and not exposed by any existing `CredentialStatusVerifier` strategy. Intentional during the DOME legacy sunset window; inline `TODO` captures the open decision (migrate legacy to `BitstringStatusListEntry` vs implement a real `PlainListEntityVerifier` adapter).

### Changed - 2026-06-18
- Upgraded `org.bouncycastle:bcprov-jdk18on` from `1.80` to `1.84`. 
- Upgraded `org.bouncycastle:bcpkix-jdk18on` from `1.80` to `1.84`.
- Removed explicit version pin from `jackson-dataformat-yaml` to use the Spring Boot managed BOM version.

### Fixed - 2026-06-22

- **SD-JWT credential types missing from dispatch catalogue**: `learcredential.employee.sd.1`, `learcredential.machine.sd.1` and `doctorid.sd.1` were absent from the `verifier.dispatch.rules` introduced in eba0126 (PR #31). Any wallet presenting an SD-JWT VC received `UnknownCredentialFormatException → HTTP 400` after full JWT + KB-JWT + status-list verification had already passed. Added the three SD-JWT config IDs to the `bumped` rule set. `FlagDefaultsTest` updated to assert the new catalogue sizes (6 legacy / 6 bumped / 12 total) and verify the SD-JWT entries explicitly.

### Added - 2026-06-17

- **Dual-format dispatcher (US-08 / EUDISTACK-145)**: new `CredentialSchemaDispatcher` port + `ContextAndTypeCredentialSchemaDispatcher` adapter that classifies every incoming credential as `LEGACY_V1_1` or `BUMPED_V2_0` from `type[]` + `@context`, deterministically and without try/catch fallback (AD-3). The decision drives a `LegacyCredentialReader` / `BumpedCredentialReader` SPI and an `AccessTokenBuilder` (`JwsAccessTokenBuilder`) that wraps the credential under `vc` only for VCDM v2.0 — preserving the legacy wrap for v1.1 (FR-06a). Domain ports: `CredentialReader`, `AccessTokenBuilder`, `CredentialSchemaDispatcher`, `TenantConfigPort`. Records: `DispatchDecision`, `DispatchRule`, `DispatchReason`, `CredentialFormat`, `BuildContext`, `ReaderResult`, `TenantDomeConfig`.
- **Independent feature flags `verifier.dome.legacy-read-enabled` and `verifier.dome.bumped-read-enabled`** (`TenantDomeConfigProperties` + `PropertiesTenantConfigAdapter`): boolean toggles (default `true`) that gate legacy and bumped credential acceptance per tenant. Closing the legacy flag triggers `LegacyFormatSunsetClosedException → 410 Gone`; disabling the bumped flag triggers `BumpedFormatTemporarilyDisabledException → 503 Service Unavailable`. Source is currently `@ConfigurationProperties`; the spec target (DB-backed `tenant_dome_config` with TTL ≤ 60 s hot-reload, AC-07 / NFR-S-145-03) is documented as follow-up.
- **Dispatcher catalogue in `application.yaml`** (`verifier.dispatch.rules.legacy/bumped`): `DispatchProperties` + `DispatchConfiguration` register a `List<DispatchRule>` of `credential-configuration-id → CredentialFormat` from configuration so adding new DOME or EUDIStack types is config-only, no recompile. Default catalogue covers `learcredential.{employee,machine}.w3c.{2,3,4}` and `gx.labelcredential.w3c.{1,2}` plus the raw DOME type aliases `LEARCredentialEmployee` and `LEARCredentialMachine`.
- **RFC 9457 Problem+JSON error mapping** (`DomeDispatchExceptionHandler`): three new exceptions (`LegacyFormatSunsetClosedException`, `BumpedFormatTemporarilyDisabledException`, `UnknownCredentialFormatException`) mapped to `410` / `503` / `400` with a stable `properties.error` code (`legacy_format_sunset_closed`, `bumped_format_temporarily_disabled`, `unknown_credential_format`) so callers can branch on the machine-readable identifier instead of the human-readable `detail`.
- **Micrometer instrumentation**: counter `dome_verifier_dispatcher_total{tenant, format, decision, reason}` and timer `dome_verifier_dispatcher_duration_ms{tenant}` in the dispatcher; counter `dome_verifier_legacy_replay_after_sunset_total{tenant}` in the exception handler. Drives the cutover dashboard / sunset-closure alerting (`architecture.md` §9.3).

### Changed - 2026-06-17

- **`AuthorizationResponseProcessorServiceImpl.handleAuthResponse`**: after JWT VP validation, the workflow now invokes `CredentialSchemaDispatcher.dispatch(credential)` so the OID4VP user-driven login path is subject to the same format gating as the M2M `client_credentials` grant (US-08 AC-07 / AC-10). The three dispatcher exceptions are added to the outer catch tree and trigger an SSE `FORMAT_GATED` event so the wallet can surface a specific message.
- **`VerifyPresentationWorkflow`**: returns a `(credential, dispatchDecision)` record after dispatch so downstream workflows can read the resolved format and config-id without re-classifying.
- **`TokenGenerationWorkflow`**: access-token construction delegated to the new `AccessTokenBuilder` port. The legacy/bumped distinction is honoured by the builder via `SchemaProfile.wrapVcInAccessToken`: VCDM v1.1 credentials pass through unmodified (their JWT already carries the `vc` wrap); VCDM v2.0 credentials are wrapped under `vc` exclusively at the verifier (FR-06a, FR-06b: issuers must not pre-wrap). `id_token` construction stays inside the workflow.
- **`ClientCredentialsValidationWorkflow`**: invokes the dispatcher to enrich logs/metrics on M2M flows and gate access at the same point as OID4VP. `grantEligibility` lookup against `SchemaProfileRegistry` unchanged.
- **`SchemaProfile`**: new boolean field `wrapVcInAccessToken` (default `false`, expected `true` for bumped profiles loaded from `eudistack-platform-assets`). Decouples format detection from access-token construction.
- **`LocalSchemaProfileRegistry`**: now scans the `legacy/` subdirectory under the external schemas path, registers `type → profile` aliases via `registerCredentialTypeAliases` so credentials carrying bare semantic types in `type[]` (e.g. `LEARCredentialEmployee`) resolve to their versioned profile, and applies the canonical W3C VCDM default `issuer.id` to `issuerIdPath` when the schema does not declare `validation.issuer_id_path`. Sample profiles matching `*.sample*.json` are skipped.
- **`LocalTrustedIssuersProvider`**: when a lookup by the credential's `issuer.id` misses (e.g. DOME credentials in full DID form `did:elsi:VATES-...`), the provider strips the `did:elsi:` prefix and retries once. A single `trusted-issuers.yaml` entry per organisation (plain identifier) now covers both EUDIStack-issued and DOME-issued credentials without duplication.
- **`CertificateValidationServiceImpl.processCertificate`**: normalises the expected issuer id by stripping the `did:elsi:` prefix before matching the certificate's `organizationIdentifier` (OID `2.5.4.97`). Resolves `MismatchOrganizationIdentifierException` on DOME credentials whose JWT signs with a QTSP certificate whose DN carries only the bare VATES code.

### Fixed - 2026-06-17

- **OID4VP login bypassed the sunset flag (US-08 AC-07 / AC-10)**: prior to this branch the legacy/bumped feature flags only affected the M2M `client_credentials` grant; OID4VP user-driven logins through `/oid4vp/auth-response` skipped the dispatcher entirely and accepted any well-formed VP, so closing the legacy flag would still mint authorization codes for legacy credentials presented from a wallet. Both code paths now share the same gating point — closing `verifier.dome.legacy-read-enabled` returns `410 Gone` consistently across M2M and user-driven flows.

### Changed - 2026-06-18
- **Unified URL generation — canonical/non-canonical distinction removed**: all requests now arrive with the `/verifier` servlet context path, so `BackendConfig.getUrl()` always appends `request.getContextPath()` unconditionally. The `X-Tenant`-based branch that stripped the context path for non-canonical routes has been deleted, along with `IssuerOverrideFilter` and its test. `AuthorizationServerSettings` no longer needs a custom filter to override the issuer; Spring AS derives it correctly from the request URL. Stale test `getUrl_nonCanonical_returnsBaseWithoutContextPath` updated to reflect the new behavior.

### Fixed 2026-06-18
- **Discovery document URLs include `/verifier` for non-prefixed access**: Spring Authorization Server derives the issuer from `request.getRequestURI()`, which always includes the servlet context path (`/verifier`). For non-canonical deployments (where the external URL has no `/verifier` prefix), the discovery document URLs were incorrect. Added `IssuerOverrideFilter`, which runs after Spring AS's `AuthorizationServerContextFilter` and replaces the issuer in `AuthorizationServerContextHolder` with the value from `BackendConfig.getUrl()` — which already strips the context path when the `X-Tenant` header is present. Proxy must set `X-Tenant` for non-prefixed routes.

### Fixed - 2026-06-17
- **CORS on public discovery endpoints**: `/.well-known/**` and `/oidc/jwks` were served by the Authorization Server filter chain (highest precedence), which applied the registered-clients CORS policy and blocked cross-origin requests from unregistered origins. These endpoints are public by spec (OpenID Connect Discovery 1.0, RFC 8414, RFC 7517) and now return a wildcard CORS configuration regardless of the requesting origin.
- **Error/login redirect blocked by SSRF check**: `CustomErrorResponseHandler` was rejecting redirects to the verifier's own `/login` and `/error` pages because the verifier's origin was not in `allowedClientsOrigins`. The handler now also allows the verifier's own origin, derived dynamically from `BackendConfig.getUrl()`.

### Changed - 2026-06-17
- Enhance app URL generation to handle canonical and non-canonical requests based on X-Tenant header.

### Added - 2026-06-16

- **Tenant Resolution Header Support**: `TenantDomainFilter` now resolves the tenant from the `X-Tenant` request header first, validating and normalizing the value to lowercase before storing it as a request attribute and in the MDC. If the header is missing, blank, or invalid, tenant resolution falls back to the first valid hostname segment obtained from `request.getServerName()`. Added the `X_TENANT_HEADER` constant to `Constants`.
- Build `allowedClientsOrigins` from registered redirect URIs to support multi-domain clients like DOME.
- Validate certificate chain
- Improved GDPR compliance by reducing PII logging.

## [3.1.7] - 2026-06-09

### Fixed

- **Cryptographic Binding**: `validateCryptographicBinding()` now follows a priority fallback chain instead of failing immediately when `cnf.jwk` is absent. Chain: (1) `cnf.jwk` — direct JWK Thumbprint comparison (RFC 7638), (2) `cnf.kid` — DID resolution via `DIDService` + thumbprint, (3) `credentialSubject.mandate.mandatee.id` — DID resolution via `DIDService` + thumbprint. Supports both W3C (`credentialSubject.mandate.mandatee.id`) and SD-JWT flat (`mandate.mandatee.id`) credential formats.

## [3.1.6] - 2026-05-28

### Added
- Add support deferred critical extensions in JWS verification

## [3.1.5] - 2026-05-12

### Fixed

- Extract mandator organization identifier without trust framework call

## [3.1.4] - 2026-05-12

### Changed
- **Authorization Flow**: Updated the `authorization-request` logic to support metadata transmission.
- **ClientMetadata:** Updated the `clientMetadata` structure to align with the latest metadata specifications and requirements.
- **Testing:** Updated existing tests to validate the integrity of the updated `clientMetadata` and authorization workflows.

### Fixed

- Implemented a custom Logback `PatternLayout` (`MaskingPatternLayout`) for the `CONSOLE` appender to redact PII and secrets in application logs (emails, JWTs, Bearer tokens, `tx_code`, `access_token`, `refresh_token`, passwords and `secret`).
- Avoid cryptographic binding validation for client credentials presentation.

## [3.1.3] - 2026-04-23

### Changed

- **CI deploy health check is now warning-only**: `deploy.yml` was failing the deploy on non-200 responses, but the configured host (`verifier-stg.api.altia.eudistack.net`) does not resolve from the GitHub runner — `altia` is not published in Route53, only tenant subdomains (`<tenant>-stg.eudistack.net`) go through CloudFront. The issuer workflow has always treated the same condition as a warning, which is why its deploys kept "passing". Aligned the verifier step to emit `::warning::` instead of `::error::` + `exit 1`, so a broken post-deploy probe no longer blocks rollouts while the real target-group health check (managed by `aws ecs wait services-stable`) keeps validating task health. True end-to-end validation should be performed manually against `https://<tenant>-stg.eudistack.net/verifier/health`.

## [3.1.2] - 2026-04-23

### Fixed

- **CI deploy health check**: `deploy.yml` probed `https://verifier-<env>.api.altia.eudistack.net/health`, but the ALB only routes `/verifier/*` to the verifier target group and Spring exposes the endpoint at `/verifier/health` (context-path introduced in 3.1.0). The health step returned HTTP 000 for five attempts and failed the deploy. Updated `HEALTH_URL` to `/verifier/health`.

## [3.1.1] - 2026-04-23

### Changed

- **`application.yaml`**: `server.forward-headers-strategy: framework` remains hardcoded, but the matching `SERVER_FORWARD_HEADERS_STRATEGY` env var has been removed from the ECS task definition in `eudistack-platform-iac` to eliminate redundancy. Behaviour unchanged.

### Fixed

- `PublicCorsConfigTest`: aligned assertion with production config that includes `Cache-Control` in allowed headers (added in 3.0.3). CI `:test` task was failing with `expected: <[Content-Type, Authorization]> but was: <[Content-Type, Authorization, Cache-Control]>`.

## [3.1.0] - 2026-04-20

### Fixed (EUDI-064: AWS deployment readiness) — Verifier context-path

- **AWS deployment readiness (CloudFront + ALB, no nginx):** previously the verifier relied on nginx to strip the `/verifier/` prefix before forwarding requests; Spring controllers were mapped without the prefix (e.g. `@RequestMapping("/api/login")`). On AWS, requests arrive at the pod with `/verifier/...` intact and Spring did not match them.
  - `application.yaml`: added `server.servlet.context-path: ${APP_CONTEXT_PATH:/verifier}` so Spring itself handles the prefix. The default keeps local dev via nginx working (nginx still forwards with the prefix) and AWS direct routing works without extra infrastructure.
  - `CustomAuthorizationRequestConverter`: replaced hardcoded `"/verifier/login"` and `"/verifier/error"` strings with dynamic construction from `HttpServletRequest.getContextPath()`. The value is captured in `convert()` and propagated through `AuthorizationContext` so login and error redirect URLs honour whatever context-path is active.
  - `SecurityHeadersFilter` and `RateLimitFilter` now strip the context-path before matching request URIs, so security headers and rate limiting work consistently regardless of the active context-path.
  - OID4VP / OIDC endpoints moved under `/verifier/` (Spring Authorization Server auto-prepends the context-path).
  - Added two unit tests verifying that the login and error redirect URLs are built from the request's context-path and contain no hardcoded `/verifier` segment. Full suite: 497 tests pass.

## [3.0.3] - 2026-04-15

### Added

- Added `Cache-Control` to allowed headers in `PublicCorsConfig` to support caching directives from wallets and prevent CORS errors on certain requests (e.g. VP submission with cache hints).

## [3.0.2] - 2026-04-15

### Added

- **EUDI-033:** Optional `loginPageUri` field in OIDC client registry for custom login page redirects
- SSE event notifications for VP validation failures (error feedback to frontend)

## [3.0.1] - 2026-04-13

### Added

- **EUDI-013:** Dual VCDM v1.1/v2.0 credential extraction in `extractVCFromPayload()` — detects format by presence of `vc` claim
- **EUDI-013:** Legacy schema profiles for `LEARCredentialEmployee` and `LEARCredentialMachine` (DOME v2-v3 backward compatibility)
- **EUDI-013:** DCQL queries for legacy credential types alongside new `.w3c.4`/`.w3c.3` types
- RSA key support in `CertificateValidationServiceImpl` for W3C VP path (QTSP compatibility)
- RSA minimum key size enforcement (reject < 2048 bits, warn 2048-3072)
- **Nested SD-JWT verification (RFC 9901)** — `SdJwtVerificationServiceImpl` recursively resolves `_sd` arrays at any nesting depth. Supports mandate wrapper structure. (EUDI-012)
- **Empty path embed resolution** — `SchemaProfileClaimsExtractor` supports empty path to embed the full credential as `vc` claim in access tokens for DOME compatibility. (EUDI-033)

### Fixed

- **SD-JWT issuer signature: x5c takes priority over DID resolution (EUDISTACK-154)** — When the SD-JWT `iss` claim started with `did:` (e.g. `did:elsi:VATES-...`) but the JWT was signed via QTSP with an `x5c` certificate chain in the header, the verifier attempted DID resolution first and failed because only `did:key` is supported. Now `x5c` takes priority when present, falling back to DID only when no certificate chain exists.
- **Error logging includes exception message** — `ErrorResponseFactory` now logs `ex.getMessage()` alongside the error type, making 401 failures diagnosable from logs without reproducing.
- **Issuer identification uses profile `issuer_id_path`** — `VpServiceImpl` now resolves the issuer ID from the schema profile path (e.g. `issuer.organizationIdentifier` for W3C, `iss` for SD-JWT) instead of the JWT `iss` claim. Previously `extractIssFromJwt()` returned `did:elsi:VATES-...` which didn't match the trusted issuers list. Removed `extractIssFromJwt()`.
- **RSA key rejection in BitstringStatusListVerifier** — `CertificateValidationServiceImpl.verifyJWTSignature` now accepts both EC and RSA public keys. Previously only EC was accepted, causing Status List Credential validation to fail when the issuer signs with an RSA certificate.

### Removed

- **Dead embedded schemas** — Removed `src/main/resources/schemas/LEARCredential*.jwt_vc_json.v*.json` files (old naming convention, never resolved by `LocalSchemaResolver`).
- **Embedded local/ fallback** — Removed `src/main/resources/local/` directory (`clients.yaml`, `trusted-issuers.yaml`). All configuration is mounted externally via Docker volumes.

### Changed

- **DCQL profiles simplified** — Reduced to two scopes (`learcredential`, `doctorid`) instead of redundant `learcredential.employee`/`learcredential.machine` sub-profiles.
- **EUDI-013:** Rename credential type IDs: `learcredential.employee.w3c.1` → `.w3c.4`, `learcredential.machine.w3c.1` → `.w3c.3`
- **EUDI-013:** `extractIssFromJwt()` now supports v2.0 issuer property (string or object) in addition to JWT `iss` claim
- **Actuator config migrated to Spring Boot 3.5 `access` API** — Replace deprecated `enabled-by-default: false` / `enabled: true` with `access: none` / `access: unrestricted`.
- **Health probes enabled** — Added `liveness` and `readiness` state indicators. Parameterized `show-details` via `MANAGEMENT_HEALTH_SHOW_DETAILS` env var (default: `when-authorized`).

## [3.0.0] - 2026-03-24

### Security

- **PKCE S256 enforced** — PLAIN method rejected per HAIP / RFC 7636 §4.2 (S1).
- **Revocation fail-closed** — Credential rejected if revocation status cannot be determined, both JWT VP and SD-JWT paths (S2).
- **Cache DoS protection** — All `CacheStore` instances bounded with `maximumSize(10000)` (S3/F5).
- **Per-IP rate limiting** — `RateLimitFilter` with 120 req/min general, 30 req/min on auth endpoints, atomic counters (S4).
- **Token Status List signature verification** — JWT signature verified via x5c or DID before trusting status data (S5).
- **Health endpoint hardened** — `show-details: when-authorized` (S6).
- **Open redirect prevention** — `CustomErrorResponseHandler` validates redirect URI against portal domain (S7).
- **ES256 preferred, RSA accepted** — `SdJwtVerificationServiceImpl` and `TokenStatusListVerifier` accept both EC (ES256) and RSA (RS256/PS256) signatures for QTSP compatibility (S8). See _RSA deprecation plan_ below.
- **SSRF bypass for local dev** — `verifier.ssrf.allow-private` property (default `false`) disables private/loopback IP checks in `SafeUrlValidator`. Required for local dev because `*.127.0.0.1.nip.io` resolves to loopback. **Must remain `false` in production** (S14).
- **Log sanitization** — Authorization codes truncated, DN/keys/JWKS not logged at INFO, state truncated in SSE logs (S9/F4).
- **Input validation** — `@Validated` + `@NotBlank` / `@Size` on `Oid4vpController` parameters (F1).
- **Security headers** — `SecurityHeadersFilter` adds HSTS, X-Content-Type-Options, X-Frame-Options, CSP, Referrer-Policy, Permissions-Policy, conditional Cache-Control (F2).
- **Error message leak prevention** — All `GlobalExceptionHandler` methods use `handleSafe`; `handleWith` removed from `ErrorResponseFactory` (F3/O1).
- **SSE connection limit** — `SseEmitterStore` bounded at 5000 concurrent emitters (F6).
- **Refresh token rotation** — Token invalidated on use in `CustomTokenRequestConverter` (F10).
- **Swagger UI disabled by default** — Controlled via `SPRINGDOC_ENABLED` env var (F8).
- **Validation exception handlers** — `ConstraintViolationException` and `HandlerMethodValidationException` return 400 (W6).
- **Dependency updates** — `org.json` 20230227→20240303, `jackson-dataformat-yaml` 2.17.2→2.18.2 (F7).

### Added
- **Schema-agnostic credential pipeline** — `GenericCredential(JsonNode, SchemaProfile)` replaces all typed LEARCredential POJOs. Validation, claims extraction, revocation, and M2M eligibility are driven by `.profile.json` files. Adding a new credential type requires zero Java code (EUDI-020 FR-10).
- **Profile-driven validation metadata** — `SchemaProfile` extended with `ValidationPaths`, `RevocationPaths`, `grantEligibility`, `schemaRequired`, `issuerIdPath`, `mandatorOrgIdPath`. All `.profile.json` files updated.
- **Classpath schema auto-discovery** — `LocalSchemaProfileRegistry` scans `classpath:schemas/*.json` automatically via `ResourcePatternResolver`. No hardcoded filename arrays.
- **JSON Schema validation in VP pipeline** — `CredentialValidator` wired into `VpServiceImpl` as Step 2b. Schema failures throw `CredentialSchemaValidationException`.
- **OID4VP `client_metadata`** — Authorization Request JWT includes `client_metadata` with `vp_formats_supported` (ES256 for `dc+sd-jwt` and `jwt_vc_json`) when client_id uses `x509_hash:` or `did:` prefix (OID4VP §5.1) (EUDI-020 FR-05).
- **OpenAPI annotations** — `@Tag`, `@Operation`, `@ApiResponse`, `@Parameter` on all 4 custom endpoints. `@Schema` on response models. Swagger UI at `/swagger-ui.html` (EUDI-020 FR-07).
- **CORS policy tests** — 28 tests: integration tests for public endpoint wildcard CORS, unit tests for `PublicCorsConfig` and `RegisteredClientsCorsConfig` (EUDI-020 FR-08).
- **Tenant claim in access token** — Signed `tenant` claim in JWT access token from OIDC client registration (EUDI-017 Phase A).
- **DCQL query support** — SD-JWT VC credential queries using DCQL for OID4VP 1.0 compliance.
- **SD-JWT VC verification** — Full SD-JWT VC (RFC 9901) verification pipeline with selective disclosure validation.

### Removed
- **LEARCredential typed models** — Deleted entire `lear/` model hierarchy (39 Java files), `LEARCredentialType` enum, `CredentialMapperService`, `IssuerDeserializer`, `Issuer`/`SimpleIssuer`/`DetailedIssuer` — replaced by `GenericCredential` (EUDI-020 FR-10).
- **Hardcoded M2M type checks** — `MACHINE_CONFIG_IDS` set and `startsWith("learcredential.machine.")` replaced by profile-driven `grant_eligibility` (EUDI-020 FR-10).
- **Hardcoded constants** — `LOGIN_TIMEOUT`, `LOGIN_TIMEOUT_CHRONO_UNIT`, `IS_NONCE_REQUIRED_ON_FAPI_PROFILE` removed from `Constants.java` (EUDI-020 FR-06).

### Changed
- **VP validation pipeline** — `VpServiceImpl` uses `GenericCredentialFactory` + profile-driven paths for time window, revocation, issuer org ID, and mandator validation. Mandator check is conditional on profile configuration (EUDI-020 FR-10).
- **Configurable login timeout and FAPI nonce** — `verifier.backend.login-timeout-seconds` and `fapi-nonce-required` in `application.yaml` with env var overrides (EUDI-020 FR-06).
- **Credential type detection** — Switched from hardcoded type strings to `credential_configuration_id` pattern.
- **Token claim extraction** — Refactored `CredentialClaimsExtractor` to support both W3C and SD-JWT VC formats.
- **JTI replay cache** — `JtiTokenCache` now uses `CacheStore<String>` with TTL-based expiry (1800s) instead of unbounded `HashSet`.
- **OID4VP authorization request** — `aud` set to `https://self-issued.me/v2` per OID4VP §5.8; `client_id_scheme` removed per §5.9.
- **Virtual threads** — Enabled Spring virtual threads for I/O-bound operations.

## [v2.1.0] - 2026-02-27

### Added
- **Hexagonal architecture**: Reorganized entire codebase into 2 bounded contexts (`verifier/`, `oauth2/`) + `shared/` module with ports & adapters pattern.
- **Application workflows**: Extracted business logic from OAuth2 filters into testable workflow classes (AuthorizationRequestBuildWorkflow, TokenGenerationWorkflow, ClientCredentialsValidationWorkflow, VerifyPresentationWorkflow).
- **External file injection**: Clients YAML, trusted issuers YAML, and JSON Schemas can now be injected via Docker volumes or Kubernetes ConfigMaps without rebuilding the image (`VERIFIER_BACKEND_LOCALFILES_CLIENTSPATH`, `VERIFIER_BACKEND_SSO_CONFIG_PATH`, `VERIFIER_BACKEND_LOCALFILES_TRUSTEDISSUERSPATH`, `VERIFIER_BACKEND_LOCALFILES_SCHEMASDIR`).
- **ArchUnit enforcement**: 17 architecture rules validating hexagonal layers, bounded context isolation, naming conventions, and dependency constraints.
- **Deployment guide**: Comprehensive deployment documentation at `.claude/docs/deployment.md`.
- **SSE login notification**: New `SseEmitterStore` + `LoginSseController` (`/api/login/events?state=...`) replaces WebSocket for cross-device QR login flow.
- **External frontend support**: New `VERIFIER_FRONTEND_PORTALURL` config property. `CustomAuthorizationRequestConverter` redirects to external Angular SPA instead of embedded Thymeleaf pages.
- **Portal CORS**: New `PortalCorsConfig` allows the external SPA (`portalUrl`) to access `/api/login/**` endpoints.

### Changed
- **Java 17 -> 25**: Updated to Java 25 with Eclipse Temurin runtime.
- **Gradle 8.8 -> 9.1.0**: Updated build tool and wrapper.
- **Spring Boot 3.3.2 -> 3.5.11**: Major framework upgrade.
- **Dockerfile**: `gradle:9.1.0-jdk25` build stage + `eclipse-temurin:25-jre-alpine` runtime.
- **OAuth2 filters slimmed down**: CustomAuthorizationRequestConverter (524->250 lines), CustomAuthenticationProvider (392->200 lines), CustomTokenRequestConverter (229->150 lines) — all delegate to application workflows.
- **ArchUnit 1.3.0 -> 1.4.1**: Java 25 bytecode support.
- **OWASP dependency-check 9.1.0 -> 12.2.0**, SonarQube plugin 5.1.0 -> 6.0.1, Swagger 2.2.22 -> 2.2.28.
- **AuthorizationResponseProcessorServiceImpl**: `SimpMessagingTemplate` replaced by `SseEmitterStore.send(state, redirectUrl)`.
- **FrontendProperties**: Simplified to a single `portalUrl` field. Colors, assets, URLs, and defaultLang moved to Angular SPA `theme.json`.

### Removed
- **Thymeleaf**: Removed `spring-boot-starter-thymeleaf`, 6 HTML templates (login-en/es/ca, client-authentication-error-en/es/ca), all static CSS/JS/images.
- **WebSocket**: Removed `spring-boot-starter-websocket`, `WebSocketConfig`, SockJS/STOMP infrastructure.
- **QR server-side**: Removed `com.github.kenglxn.QRGen`, `LoginQrController`, `QRCodeGenerationException`. QR is now generated client-side by the Angular SPA.
- **ClientErrorController**: Error page now served by Angular SPA at `{portalUrl}/error`.

## [v2.0.12](https://github.com/in2workspace/in2-verifier-api/releases/tag/v2.0.12)

### Changed

- Read bitstring-encoded lists using MSB-first ordering.

## [v2.0.11](https://github.com/in2workspace/in2-verifier-api/releases/tag/v2.0.11)

### Added

- Add support for BitstringStatusListEntry credential status type.

## [v2.0.10](https://github.com/in2workspace/in2-verifier-api/releases/tag/v2.0.10)
### Added
- Added support for cryptographic binding

## [v2.0.9](https://github.com/in2workspace/in2-verifier-api/releases/tag/v2.0.9)
### Changed
- In login template, enhance logo responsiveness.

## [v2.0.8](https://github.com/in2workspace/in2-verifier-api/releases/tag/v2.0.8)
### Changed
- In login template, change 'dark-primary' variable name to 'secondary', and remove QR padding.

## [v2.0.7](https://github.com/in2workspace/in2-verifier-api/releases/tag/v2.0.7)
### Changed
- - Resolve logo and favicon URLs dynamically using a configurable images base URL and paths.

## [v2.0.6](https://github.com/in2workspace/in2-verifier-api/releases/tag/v2.0.6)
### Added
- Altia and ISBE favicons.

### Changed
- Rename DOME favicon.

## [v2.0.5](https://github.com/in2workspace/in2-verifier-api/releases/tag/v2.0.5)
### Fixed
- Small text fixes in login template. 

## [v2.0.4](https://github.com/in2workspace/in2-verifier-api/releases/tag/v2.0.4)
### Removed
- Remove hardcoded visible "DOME" references in UI.

## [v2.0.3](https://github.com/in2workspace/in2-verifier-api/releases/tag/v2.0.3)
### Changed
- For frontend pages, set language from Accept-Language header before using default language.

## [v2.0.2](https://github.com/in2workspace/in2-verifier-api/releases/tag/v2.0.2)
### Added
- Get default language from configuration, use it to translate HTML templates.

## [v2.0.1](https://github.com/in2workspace/in2-verifier-api/releases/tag/v2.0.1)
- ### Added
- Implement Authorization Code Flow with PKCE

## [v2.0.0](https://github.com/in2workspace/in2-verifier-api/releases/tag/v2.0.0)
- New major version to align with the new major version of EUDIStack project.

## [v1.3.11](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.3.10)
### Added
- Added revocation function for new credentials with credentialStatus.
- Test for verify that is working the revocation

## [v1.3.10](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.3.10)
### Added
- Added access for prometheus at spring security at matcher.

## [v1.3.9](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.3.9)
### Added
- Added access for prometheus at spring security.

## [v1.3.8](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.3.8)
### Added
- Validated audience and nonce for OpenID4VP.
- Added specific OpenID4VP exceptions.
- Handled type claim in Authorization Request.

## [v1.3.7](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.3.7)
### Fixed
- Modify the response token according to the grant type (client_credentials should not include id_token or 
refresh_token).
- Set the scopes profile and email in the response id_token, regardless of whether they are sent in the request.
- Change the client_id_schema to did:key in the authorization request.
- Modify the client_id in the response access_token so that it returns the URL.
- Add LEARCredentialMachine.
- Extract DID Key as environment variable.

## [v1.3.6](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.3.6)
### Fixed
- Add compatibility on LEARCredentialEmployee v2.0 for LEARCredential v1.0 claims

## [v1.3.5](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.3.5)
### Fixed
- Problem related to the M2M vp_token validation

## [v1.3.4](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.3.4)
### Fixed
- Problem logging in with token when the login time has run out.

## [v1.3.3](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.3.3)
### Fixed
- Problem with issuer serialization

## [v1.3.2](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.3.2)
### Fixed
- Access token timeout

## [v1.3.1](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.3.1)
### Fixed
- Error on JsonProperty annotation in the LEARCredential

## [v1.3.0](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.3.0)
### Added
- Compatibility for LEARCredentialEmployee v2.0

## [v1.2.1](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.2.1)
### Modified
- Updated DOME Logo

## [v1.2.0](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.2.0)
### Modified
- Updated Login page UI
- Refactor configuration parameters: removed unnecessary ones and grouped internal ones into frontend/backend categories.

## [v1.1.0](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.1.0)
### Added
- Add refresh token support for the OpenID Connect flow
- Add nonce support for the OpenID Connect authorization code flow

## [v1.0.17](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.17)
### Added
- Add documentation for OIDC client registration and interaction with the verifier.

## [v1.0.16](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.16)
### Fixed
- Add time window validation for the credential in the Verifiable Presentation

## [v1.0.15](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.15)
### Fixed
- Fix token serialization issue
- Add cors config for registered clients

## [v1.0.14](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.14)
### Fixed
- Rename the verifiableCredential claim of the access token to vc

## [v1.0.13](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.13)
### Fixed
- Fix contact us link not working

## [v1.0.12](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.12)
### Fixed
- Unauthorized Http response code for failed validation of VP token

## [v1.0.11](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.11)
### Fixed
- Add cors configuration to allow requests from external wallets, on the endpoints the wallet use.

## [v1.0.10](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.10)
### Fixed
- Add an error page for errors during the client authentication request.

## [v1.0.9](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.9)
### Fixed
- Fix images url
- Fix spacing between navbar and content for tablets width range

## [v1.0.8](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.8)
### Fixed
- Fix color contrast 
- Use brand colors, font and favicon
- Fix layout responsiveness

## [v1.0.7](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.7)
### Fixed
- Fix the JWKS endpoint response to use the claim `use` with `sig` value.

## [v1.0.6](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.6)
### Fixed
- Authentication request fix to comply with the OpenID Connect Core standard.

## [v1.0.5](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.5)
### Fixed
- Token response fix to comply with the OpenID Connect Core standard.

## [v1.0.4](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.4)
### Fixed
- Fix security issue with the signature verification.

## [v1.0.3](https://github.com/in2workspace/in2-verifier-api/releases/tag/v1.0.3)
### Added
- Support for OpenID Connect.
  - Only uses Authentication using the Authorization Code Flow (without PKCE).
  - Only uses Claims with Requesting Claims using Scope Values (openid learcredential)
  - Only uses Passing Request Parameters as JWTs (Passing a Request Object by Reference).
  - Only use Client Authentication method with Private Key JWT.
  - Only uses for P-256 ECDSA keys for Signing Access Token.
- Support for OpenID for Verifiable Presentations (OID4VP).
  - Implement VP Proof of Possession verification.
  - Implement Issuers, Participants and Services verification against the DOME Trust Framework.
  - Implement VC verification against the DOME Revoked Credentials List.
- Support FAPI
  - Only use request_uri as a REQUIRED claim in the Authentication Request Object.
- Implement DOME Human-To-Machine (H2M) authentication.
  - Implement Login page with QR code.
- Implement DOME Machine-To-Machine (M2M) authentication.
- Integrate with the DOME Trust Framework.

### Fixed
- Fix the issue with Login page not showing Wallet URL.
- Fix the issue with Login page not valid Registration URL.
- Fix the issue with Login page not redirecting to the Relying Party after expiration of the QR code.
