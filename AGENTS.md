# AGENTS.md — BeamFoundry Rays Web Security Guide

Guidance for developers and AI coding agents working on **BeamFoundry Rays Web Security** (`github.com/BeamFoundry/rays-web-security`).

## 1. Project Overview

**Rays Web Security** is the web-framework-agnostic authentication, authorization, and TLS/certificate security module for the **BeamFoundry Rays** IoC framework (`github.com/BeamFoundry/rays`). Inspired by Spring Security, it provides:

- **Multi-chain, multi-server HTTP security (`pkg/config`, `internal/chain`)**: Fluent `HttpSecurityBuilder` supporting path-scoped `HttpSecurity` chains (`AntMatcher`), method/path authorization rules, CSRF toggle, configurable session creation policies, and multi-framework isolation via `SecurityEngine`.
- **Pluggable authentication & providers (`pkg/core`, `pkg/auth`, `internal/manager`)**: `AuthenticationManager` (`AuthenticationProviderManager`) delegating to `AuthenticationProvider` Beams, supporting HTTP Basic, Form Login (with session fixation protection and optional `MessageSourceValidator` i18n error translation), Remember-Me cookies, Pre-Authentication (reverse-proxy headers and/or verified mTLS certificates), and custom Prototype `SecurityFilter` extensions (such as `rays-web-security-oauth2` and `rays-web-security-webauthn`).
- **Goroutine-local `SecurityContextHolder` (`internal/chain/security_context.go`)**: Backed by `github.com/timandy/routine` (`ThreadLocal[SecurityContext]`).
- **Spring Security-compatible password encoders (`pkg/password`)**: `DelegatingPasswordEncoder` (`{id}hash` format) wrapping `bcrypt`, `argon2` (Argon2id/Argon2i), `pbkdf2` (Spring/Django/PHC), `scrypt` (Spring/PHC), and `noop`.
- **Stateless token-based Remember-Me (`pkg/rememberme`)**: Signed SHA-256 cookie auto-login integrated into the filter chain and form login/logout lifecycle.
- **TLS, mTLS, CRL, and OCSP verification (`pkg/certs`)**: Framework-independent `ServerTLSProvider`, `ServerTLSCustomizer`, and `ClientTLSProvider` implementations for server/client TLS 1.2+, ACME/Let's Encrypt, mutual TLS, X.509 v2 CRL revocation checks, and cached OCSP checks.
- **In-memory test doubles & hot-path benchmarks (`pkg/testing`)**: `MockSecurityAppHandler`, `MockSecurityHandler`, `InMemoryUserDetailsManager`, and `BenchmarkSecurityFilterChain` suites.

- **Go version:** `1.27`
- **Core dependencies:** `github.com/BeamFoundry/rays` (`v0.6.0`), `github.com/timandy/routine`, `github.com/go-playground/validator/v10`, `github.com/go-resty/resty/v2`, `golang.org/x/crypto`, plus `github.com/onsi/ginkgo/v2` and `github.com/onsi/gomega` for testing.

---

## 2. Repository Layout

```text
.
├── rays_web_security.go             # Root entrypoint (package rays_web_security); blank-import initializes internal/autoconfig
├── internal/
│   ├── autoconfig/
│   │   ├── default.go               # DefaultConfiguration: default PasswordEncoder, UserDetails/PreAuth providers & services (ConditionalOnMissingBeam)
│   │   └── default_test.go          # Ginkgo specs for auto-configuration and Beam overrides
│   ├── chain/
│   │   ├── chain.go                 # DefaultSecurityFilterChain: SecurityEngine validation, server normalization, 5-stage request pipeline
│   │   ├── security_context.go      # DefaultSecurityContext & ThreadLocal DefaultSecurityContextHolder
│   │   ├── basic.go                 # BasicAuthFilter (Prototype SecurityFilter)
│   │   ├── form.go                  # FormLoginFilter (Prototype SecurityFilter + SecurityEndpointRegistration + SessionAwareFilter)
│   │   ├── preauth.go               # PreAuthFilter (Prototype SecurityFilter; proxy headers & verified mTLS fallback)
│   │   └── *_test.go                # Ginkgo suite, chain, multi-engine, and preauth specs
│   └── manager/
│       ├── authen_manager.go        # AuthenticationProviderManager (Service + Manager)
│       ├── user_authprovider.go     # UserDetailsAuthenticationProvider, AnonymousAuthenticationProvider, RememberMeAuthenticationProvider
│       ├── preauth_provider.go      # PreAuthenticatedAuthenticationProvider
│       └── *_test.go                # Ginkgo manager & preauth provider specs
├── pkg/
│   ├── core/                        # Public interfaces & contracts (Authentication, UserDetails, SecurityFilterChain, SecurityEngine, SecurityHandler, etc.)
│   │   ├── interface.go             # Auth, Principal, GrantedAuthority/Authority, UserDetails, Services, Providers, PasswordEncoder, RememberMeService
│   │   ├── security.go              # SecurityContext, SecurityContextHolder, SecurityHandler, TLSConnectionHandler, SecurityAppHandler, SecurityEngine, SecurityFilter
│   │   ├── events.go                # SecurityEventFilter, PreAuthenticationFilter, PostAuthorisationFilter markers
│   │   └── exceptions.go            # AuthenticationException, SecurityFilterChainException, DefaultSecurityFilterChainException
│   ├── config/                      # Fluent HttpSecurityBuilder & policy/matcher/feature configurers
│   │   ├── http_security.go         # HttpSecurity, HttpSecurityBuilder, PostConstruct filter assembly
│   │   ├── authorized_request.go    # AuthorizedHttpRequest & AuthorizedHttpRequestConfigurer
│   │   ├── http_policy.go           # HttpPolicy & HttpPolicyConfigurer (PermitAll, DenyAll, HasRole/Authority, Anonymous, Authenticated)
│   │   ├── http_matcher.go          # HttpMatcher (PATHS, METHOD, METHOD_AND_PATHS via AntMatcher)
│   │   ├── form_login.go            # FormLogin & FormLoginConfigurer
│   │   ├── preauth.go               # PreAuth & PreAuthConfigurer
│   │   ├── csrf.go                  # CsrfEnabler & CsrfConfigurer
│   │   ├── session_creation.go      # SessionCreationPolicy (IF_REQUIRED, ALWAYS, NEVER, STATELESS)
│   │   └── export_test.go           # White-box test hooks for config_test
│   ├── auth/                        # Concrete tokens, authentication exceptions, and pre-auth UserDetails services
│   │   ├── user_authtoken.go        # AbstractAuthenticationToken, UsernamePassword, Anonymous, RememberMe, PreAuthenticated tokens (gob-registered)
│   │   ├── auth_exceptions.go       # Internal, BadCredentials, ProviderNotFound, AccountStatus (Expired/CredentialsExpired/Disabled/Locked)
│   │   └── preauth_services.go      # UserDetailsByNameServiceWrapper, PreAuthenticatedGrantedAuthoritiesUserDetailsService
│   ├── password/                    # PasswordEncoder implementations & export_test.go
│   │   ├── delegating_password_encoder.go
│   │   ├── bcrypt_password_encoder.go
│   │   ├── argon2_password_encoder.go
│   │   ├── pbkdf2_password_encoder.go
│   │   ├── scrypt_password_encoder.go
│   │   ├── noop_password_encoder.go
│   │   └── rand.go
│   ├── rememberme/
│   │   └── rememberme_token_service.go  # TokenBasedRememberMeService
│   ├── certs/                       # TLS, mTLS, CRL, and OCSP providers & customizers (+ testdata/, export_test.go)
│   │   ├── interfaces.go            # ServerTLSProvider, ServerTLSCustomizer, ClientTLSProvider, ConfigureServerTLS, ConfigureClientTLS, sentinel Errors
│   │   ├── server.go                # ServerCertificateProvider, ACMECertificateProvider
│   │   ├── client.go                # ClientCertificateProvider
│   │   ├── mtls.go                  # MutualTLSCustomizer
│   │   ├── crl.go                   # MutualTLSWithCRLCustomizer
│   │   └── ocsp.go                  # MutualTLSWithOCSPCustomizer
│   └── testing/                     # Reusable in-memory mocks, test users, and security chain benchmarks
│       ├── mock.go                  # MockSecurityRouter, MockSecurityAppHandler, MockSecurityHandler
│       ├── user.go                  # InMemoryUser, UserBuilder (gob-registered)
│       ├── userdetails.go           # ManageableUser, UserDetailsManager, InMemoryUserDetailsManager
│       └── security_benchmark_test.go   # BenchmarkSecurityFilterChain scenarios
├── docs/                            # Hugo documentation site (hugo-book theme); source in docs/content/docs/
├── scripts/
│   ├── check-coverage.awk           # Enforces exact 100% statement coverage (no rounding)
│   ├── release-lib.sh               # Shared Git & go.mod audit helpers for release scripts
│   ├── release-preflight.sh         # Read-only prerelease / release verification (main & next)
│   └── prepare-release.sh           # Linear next -> main promotion branch helper
├── Makefile                         # Primary dev, lint, test, coverage, benchmark, cross-build, and release entrypoints
└── .golangci.yml                    # golangci-lint v2 configuration
```

> **Note on `_`-prefixed files:** Legacy/draft files such as `internal/chain/_userpass_filter.go`, `pkg/testing/_http_handler.go`, and `pkg/testing/_http_router.go` are intentionally ignored by the Go toolchain via the leading underscore. Do not reference or import them unless explicitly migrating them.

---

## 3. Architecture & Core APIs

### 3.1 Bootstrapping & Auto-Configuration (`rays_web_security.go`, `internal/autoconfig/default.go`)

Consumers blank-import `_ "github.com/BeamFoundry/rays-web-security"` alongside `github.com/BeamFoundry/rays` and a web framework connector (e.g., `rays-fiber` or `rays-echo`):

```go
package main

import (
    "os"

    "github.com/BeamFoundry/rays"
    _ "github.com/BeamFoundry/rays-fiber"
    _ "github.com/BeamFoundry/rays-web-security"
)

func main() {
    ctx := rays.ApplicationContext()
    if err := ctx.Initialize(); err != nil {
        err.LogErrorWithStackTrace()
        os.Exit(1)
    }
    ctx.Run()
}
```

Importing `rays-web-security` registers `internal/autoconfig.DefaultConfiguration`, `internal/chain`, and `internal/manager` Beams. Every factory in `DefaultConfiguration` is guarded by `ConditionalOnMissingBeam` so user-defined Beams override defaults cleanly:

| Default Beam | Condition / Behavior |
| :--- | :--- |
| `PasswordEncoder` | `DelegatingPasswordEncoder{}.NewDefault()` (encodes with `{bcrypt}`; verifies `{bcrypt}`, `{argon2}`, `{pbkdf2}`, `{scrypt}`, `{noop}`). |
| `*UserDetailsAuthenticationProvider` | Created only when an `Optional[UserDetailsService]` Beam is present; wired with the active `PasswordEncoder`. |
| `AuthenticationUserDetailsService` | Wraps `UserDetailsService` via `UserDetailsByNameServiceWrapper` when present; otherwise falls back to `PreAuthenticatedGrantedAuthoritiesUserDetailsService`. |
| `*PreAuthenticatedAuthenticationProvider` | Created when an `Optional[AuthenticationUserDetailsService]` Beam is present. |

Additionally, `AuthenticationProviderManager` (`Service` + `Manager`), `DefaultSecurityFilterChain` (`Component`), `DefaultSecurityContextHolder` (`Service`), `AnonymousAuthenticationProvider` (`Component`), `RememberMeAuthenticationProvider` (`Component`), and the three Prototype filters (`BasicAuthFilter`, `FormLoginFilter`, `PreAuthFilter`) are auto-registered.

### 3.2 `HttpSecurityBuilder` & Filter Assembly (`pkg/config`)

Define one or more `*HttpSecurity` Beams inside a Rays `Configuration` struct:

```go
type SecurityConfiguration struct {
    Configuration
}

var _, _ = any(&SecurityConfiguration{}).(Stereotype)

func (this *SecurityConfiguration) ApiSecurity() *HttpSecurity {
    return (&HttpSecurityBuilder{}).
        Match("/api/**").
        Csrf().Disable().
        SessionCreationPolicy().Stateless().
        AuthorizedHTTPRequests().
            Paths("/api/public/**").PermitAll().
            Paths("/api/admin/**").HasRole("ADMIN").
        And().
        AnyRequest().Authenticated().
        Basic().
        Build()
}
```

Key builder semantics and invariants:

- **Defaults:** `Build()` enables **CSRF by default** (`CsrfEnabler{disabled: false}`), defaults `AnyRequest()` to **`PERMIT_ALL`** if omitted, and defaults `SessionCreationPolicy` to `IF_REQUIRED` (zero value of `SessionCreationPolicyEnum`). Always declare `.AnyRequest().Authenticated()` or `.AnyRequest().DenyAll()` explicitly for protected chains.
- **Role vs. Authority:** `HasRole("ADMIN")` / `HasAnyRole([]string{"ADMIN"})` automatically prepends `"ROLE_"` (matching `Authority("ROLE_ADMIN")`). `HasAuthority` / `HasAnyAuthority` matches exact strings.
- **Path matching (`AntMatcher`):** `Match(path, paths...)` scopes an `HttpSecurity` chain to matching paths. Multiple chains may target the same server, with **at most one matcherless fallback chain** per server. Requests matching no chain when no fallback exists receive a shared `defaultPermitAllHttpSecurity`.
- **Authorization rule precedence:** `AuthorizedHTTPRequests()` rules (`Paths`, `Method`, `MethodAndPaths`) are evaluated in declaration order; the first match wins, otherwise `DefaultHTTPPolicy()` (`AnyRequest()`) applies.
- **Deterministic filter ordering (`HttpSecurity.PostConstruct`):**
  1. Legacy filters added via deprecated `AddCustomFilter` (already in `filters`)
  2. `preAuthFilter` (`PreAuthFilter`)
  3. Custom filters registered via `AddCustomSecurityFilter(name, cfg)` in registration order (`customFilterNames`)
  4. Any remaining injected `SecurityFilter` Beams sorted alphabetically by Beam name
  5. `basicAuthFilter` (`BasicAuthFilter`)
  6. `formLoginFilter` (`FormLoginFilter`)
  - Duplicates are skipped; `HasSessionAwareFilter()` is precomputed during `PostConstruct()` by checking whether any active filter implements `SessionAwareFilter`.
- **Custom Prototype `SecurityFilter` extension pattern:** Use `AddCustomSecurityFilter("myFilter", myConfig)` (or `With(fn)` returning an `HttpSecurityBuilderOption` with `And() *HttpSecurityBuilder`). Your custom filter should embed `Component` and `Prototype`, implement `SecurityFilter` (and optionally `SecurityEndpointRegistration` and/or `SessionAwareFilter`), and implement `BeamPrototypeWithContext`:
  ```go
  func (this *MyFilter) WithContext(ctx context.Context) Error {
      if parent := ctx.Value(PrototypeContextParentInstance); parent != nil {
          httpSecurity, ok := parent.(*HttpSecurity)
          if !ok {
              return NewError("IllegalArgumentException", "Only HttpSecurity may inject this type")
          }
          cfg, exists := httpSecurity.SecurityFilters()["myFilter"]
          if !exists {
              return NewError("IllegalArgumentException", "myFilter not enabled on HttpSecurity")
          }
          // store typed cfg
      }
      return nil
  }
  ```
  Returning an error from `WithContext` cleanly opts the filter out of that `HttpSecurity` instance.

### 3.3 Multi-Server & Multi-Framework `SecurityEngine` Isolation (`internal/chain/chain.go`)

Web framework connectors (`rays-fiber`, `rays-echo`, etc.) declare a `SecurityEngine` Beam returning their derived `core.Server` attribute prefix without a trailing dot (e.g., `DefaultSecurityEngine{}.New("rays.fiber")` or `"rays.echo"`).

`DefaultSecurityFilterChain` is a `Component` whose `PostConstruct()` validates all registered engines and normalizes `httpSecurity map[string][]*HttpSecurity` (`@:"Inject{GroupBy=Server,Default=primary}"`):

- **Engine prefix validation:** Rejects empty/whitespace prefixes, leading/trailing/empty dot segments (`InvalidSecurityEnginePrefix`), duplicate prefixes (`DuplicateSecurityEngine`), and prefix shadowing where one prefix is a dot-prefix of another (`AmbiguousSecurityEnginePrefix`).
- **Server binding resolution:**
  - **0 engines:** Server names pass through unchanged.
  - **1 engine:** Bare `"primary"` binds to `<prefix>.primary` (debug log); other bare names bind to `<prefix>.<name>` (warning log); qualified names matching `<prefix>.*` are kept and ordered **before** merged bare aliases; conflicting matcherless fallback chains on the same server fail with `AmbiguousSecurityServer`; mismatched dotted names fail with `InvalidSecurityServer`.
  - **2+ engines:** Every `HttpSecurity` and every `HasHttpSecurity(serverName)` / `Initialize(serverName, app)` call **must** use a qualified server name matching a registered prefix; bare names fail with `AmbiguousSecurityServer` / `AmbiguousServerName` and unknown prefixes fail with `InvalidSecurityServer` / `InvalidServerName`.
- **Initialization-phase ordering:** Because `DefaultSecurityFilterChain.PostConstruct()` runs during Rays' `Component` phase, connectors calling `HasHttpSecurity` or `Initialize` from `PostConstruct` must run in a later stereotype phase (`Application` for `BeamRunner` servers, or `Service` at earliest).

### 3.4 Request Execution Pipeline & Hot-Path Invariants (`internal/chain/chain.go`)

`DefaultSecurityFilterChain.Initialize(serverName, app)` installs 5 middleware stages on `app` (`SecurityAppHandler`), followed by endpoint registration:

1. **SecurityContext initialization:** Calls `securityContextHolder.ClearContext()`, allocates a per-request `DefaultSecurityContext` seeded with a fresh `AnonymousAuthenticationToken`, resolves and caches `*HttpSecurity` on `*DefaultSecurityContext` keyed by `(resolvedServerName, handler.Path())`, and stores it via `SetContext(ctx)`.
2. **Session middleware (`app.EnableSession(skip)`):** Skips session creation according to `SessionCreationPolicy`:
   - `ALWAYS`: never skip (`false`)
   - `IF_REQUIRED`: skip unless `app.HasSession(handler)` or `httpSecurity.HasSessionAwareFilter()`
   - `NEVER`: skip unless `app.HasSession(handler)`
   - `STATELESS`: always skip (`true`)
3. **CSRF middleware (`app.EnableCsrf(skip)`):** Skips when `httpSecurity.Csrf().Disabled()` is true.
4. **Authentication middleware:**
   - If not `STATELESS` and `app.HasSession(handler)`, restores `handler.SessionValue("authentication").(Authentication)` into `ctx` and calls `handler.Next()`.
   - Else if `httpSecurity.RememberMeService()` is present, runs `rememberMe.AutoLogin(handler)`; on success, stores authentication in session (unless `STATELESS`), updates `ctx`, and calls `handler.Next()`.
   - Else iterates `httpSecurity.Filters()`: stops immediately on any action != `NEXT` (handling it via `ex.Handle(handler)`), or breaks once `ctx.GetAuthentication().IsAuthenticated()` becomes true.
5. **Authorization middleware:**
   - Evaluates `AuthorizedHTTPRequests()` in order, falling back to `DefaultHTTPPolicy()` (updating `ctx.SetHTTPPolicyDebugValue(...)`).
   - Calls `app.PostAuthorizationFilter(handler)`.
   - On allow -> `NEXT`.
   - On deny when authenticated -> `403 Unauthorized`.
   - On deny when unauthenticated -> calls `filters[len(filters)-1].AuthenticationRequired(handler)` (or returns `401 Authentication Required` if `len(filters) == 0`).
6. **Endpoint registration:** For each `HttpSecurity` bound to the server, calls `RegisterSecurityEndpoint(app)` on every filter implementing `SecurityEndpointRegistration`.

**Hot-path performance note:** Request-path code avoids unnecessary allocations (reusing cached `*HttpSecurity` on `*DefaultSecurityContext`, guarding `Trace`/`Debug` log calls with `logger.Handler().Enabled(...)`, and precomputing policy/matcher `DebugValue()` strings at build time). Verify changes against `make benchmark-report`.

### 3.5 Built-in Authentication Flows & Security Invariants

- **HTTP Basic (`internal/chain/basic.go`):** Parses `Authorization: Basic <base64(user:pass)>` (case-insensitive scheme), returns `400` on malformed headers, `401` on authentication failure, and sets `WWW-Authenticate: basic realm=Restricted` with `401` in `AuthenticationRequired`.
- **Form Login (`internal/chain/form.go`):** Implements `SessionAwareFilter` and `SecurityEndpointRegistration`.
  - Defaults: `LoginPath="/login"`, `LogoutPath="/logout"`, `ViewName="login"`, `Username="username"`, `Password="password"`, `DefaultSuccessURL="/"`.
  - `AuthenticationRequired` saves the requested `GET` path (including `RawQuery`) or `DefaultSuccessURL` (for non-`GET`) in session key `"redirect"` and redirects (`302`) to `LoginPath`.
  - `POST LoginPath` dynamically constructs a struct with `form:"..." validate:"required"` tags, binds via `handler.BindBody(...)`, translates `validator.ValidationErrors` via optional `MessageSourceValidator` (prefix `"fields.login"`) when available, authenticates via `AuthenticationManager`, dry-checks `gob` serializability (`gob.NewEncoder(io.Discard).Encode(auth)`), calls `handler.SessionRefresh()` (session-fixation protection), stores `"authentication"` in session, invokes `RememberMeService.LoginSuccess`, and redirects.
  - **Custom `UserDetails` + `gob`:** Any concrete `UserDetails` struct stored in session **must** be registered with `encoding/gob` (`gob.Register(&MyUser{})` in `init()`); otherwise `gob` encoding logs an error and session persistence is skipped. Built-in tokens (`pkg/auth`), `Authority` (`pkg/core`), and `InMemoryUser` (`pkg/testing`) register themselves in `init()`.
- **Pre-Authentication (`internal/chain/preauth.go`, `pkg/config/preauth.go`, `internal/manager/preauth_provider.go`, `pkg/auth/preauth_services.go`):**
  - Supports reverse-proxy headers (`PrincipalHeader` default `"X-Remote-User"`, optional `CredentialsHeader`, `RolesHeader`, `RolesDelimiter` default `","`) and direct verified mTLS client certificates (`TLSConnectionHandler` with non-empty `PeerCertificates` **and** `VerifiedChains`).
  - **Header-trust boundary:**
    - When `TrustedProxies(...)` is configured (matched against `cert.Subject.CommonName` or `cert.Subject.String()`), headers are accepted **only** from a verified allow-listed proxy certificate, and proxy certificates never fall back to direct mTLS user authentication.
    - When `TrustedProxies` is empty, header mode and direct mTLS mode are mutually exclusive: a verified mTLS client certificate prevents untrusted request headers from overriding identity.
  - **mTLS fallback (`AllowMtlsFallback`, default `true`):** Extracts `CommonName`, else `EmailAddresses[0]`, else `Subject.String()` as principal and `*x509.Certificate` as credentials.
  - **Missing principal:** Returns `403` when `ExceptionOnMissing(true)`, otherwise `NEXT`.
  - `PreAuthenticatedAuthenticationProvider` loads user details via `AuthenticationUserDetailsService`, validates account status flags (`IsExpired`, `IsCredentialExpired`, `IsLocked`, `IsDisabled`), falls back to token authorities if user authorities are empty, and erases credentials.
- **Authentication Manager (`internal/manager/authen_manager.go`):**
  - `AuthenticationProviderManager` iterates all injected `[]AuthenticationProvider` Beams, picks the first where `Supports(auth)` is true, recovers panics as `InternalAuthenticationException`, logs errors, and returns `ProviderNotFoundException` if no provider supports the token.
  - `UserDetailsAuthenticationProvider` checks account flags in order (`Expired`, `CredentialExpired`, `Locked`, `Disabled`) before verifying the password, returns an authenticated `UsernamePasswordAuthenticationToken`, and calls `token.EraseCredentials()`.

### 3.6 Password Encoders (`pkg/password`)

- **`DelegatingPasswordEncoder`:** Formats hashes as `{id}<encoded>` and dispatches `Matches` by prefix. `NewDefault()` encodes with `"bcrypt"` and recognizes `"bcrypt"`, `"argon2"`, `"pbkdf2"`, `"scrypt"`, and `"noop"`.
- **`BCryptPasswordEncoder`** (alias `BcryptPasswordEncoder`): Default cost `bcrypt.DefaultCost` (10).
- **`Argon2PasswordEncoder`:** Encodes Argon2id PHC strings (`$argon2id$v=19$m=16384,t=2,p=1$...`, Spring Security 5.8+ defaults); matches both `argon2id` and `argon2i` with strict upper parameter bounds (`Argon2MaxMemoryKiB`, `Argon2MaxIterations`, `Argon2MinHashLength`..`Argon2MaxHashLength`).
- **`Pbkdf2PasswordEncoder`** (alias `PBKDF2PasswordEncoder`): Spring Security 5.8+ defaults (`PBKDF2WithHmacSHA256`, `310000` iterations, 16-byte salt, 32-byte key, Hex or optional Base64 via `SetEncodeHashAsBase64(true)`); also verifies Django (`pbkdf2_sha256$...`) and PHC (`$pbkdf2-sha256$...`) formats.
- **`SCryptPasswordEncoder`** (alias `ScryptPasswordEncoder`): Spring Security 5.8+ defaults (`N=65536, r=8, p=1, dkLen=32, saltLen=16`, `$<hex_params>$<salt>$<derived>`); also verifies PHC (`$scrypt$...`) format with resource bounds.
- **`NoOpPasswordEncoder`:** Plaintext comparison (for tests/benchmarks or legacy migration only).

### 3.7 Remember-Me Service (`pkg/rememberme`)

- `TokenBasedRememberMeService` issues `HttpOnly`, `SameSite=Strict` cookies encoding Base64(`username:expiresMilli:SHA256:sha256(username:expires:password:key)`), defaulting to parameter/cookie name `"remember-me"`, `validity = 1209600` (14 days), and `cookieSecure = false`.
- Register the `RememberMeService` as a Rays Beam before passing it into `HttpSecurityBuilder.RememberMe(...)`.
- On `LoginSuccess`, if the form parameter is absent, any existing remember-me cookie is cleared; on `Logout`, the cookie is expired.
- **Security warning (tracked in [#31](https://github.com/BeamFoundry/rays-web-security/issues/31)):** `TokenBasedRememberMeService.New(key, uds)` currently overwrites `this.key` with the hardcoded constant `"remember-me"`, ignoring the caller-supplied secret key. Because token signatures then depend only on username, expiry, stored password hash, and `"remember-me"`, anyone who obtains a stored password hash can forge a valid Remember-Me cookie (CWE-321). Do not rely on `key` for secrecy until [#31](https://github.com/BeamFoundry/rays-web-security/issues/31) is resolved.

### 3.8 TLS, mTLS, CRL & OCSP (`pkg/certs`)

- **Core interfaces & helpers (`pkg/certs/interfaces.go`):** `ServerTLSProvider`, `ServerTLSCustomizer`, `ClientTLSProvider`, `ConfigureServerTLS(provider, customizers...)`, `ConfigureClientTLS(provider)`. Providers intentionally return `(nil, nil)` when unconfigured (empty paths/options).
- **Server TLS (`pkg/certs/server.go`):**
  - `ServerCertificateProvider`: loads combined PEM (certificate, private key, intermediates) from inline PEM string or file path via `Certificate` (or deprecated `CertFile` + `CertKeyFile`, failing with `ErrIncompleteCertKeyFile` if only one is set).
  - `ACMECertificateProvider`: wraps `*autocert.Manager` (`NextProtos: ["http/1.1", "acme-tls/1"]`).
  - Both enforce `tls.VersionTLS12` (default) or `tls.VersionTLS13`, rejecting older versions with `ErrUnsupportedTLSVersion`.
- **Client TLS (`pkg/certs/client.go`):** `ClientCertificateProvider` supports inline PEM or file paths for `Certificate` and `RootCertificates`, plus `IncludeSystemCertificates` (default `false`, using an empty `x509.NewCertPool()` unless enabled).
- **Mutual TLS (`pkg/certs/mtls.go`):** `MutualTLSCustomizer` parses a PEM CA cert (inline or file), validates `cert.IsCA` (`ErrCertificateNotCA`), appends to `config.ClientCAs`, and sets `tls.RequireAndVerifyClientCert`.
- **mTLS + CRL (`pkg/certs/crl.go`):** `MutualTLSWithCRLCustomizer` configures mTLS, loads an X.509 v2 PEM CRL from `RevocationList` (inline PEM, HTTP/HTTPS URL, or local file) or the CA's `CRLDistributionPoints`, verifies its signature against the CA and `NextUpdate` freshness (`ErrCRLExpired`), and chains `config.VerifyConnection` to reject revoked serials (`ErrCertificateRevoked`).
- **mTLS + OCSP (`pkg/certs/ocsp.go`):** `MutualTLSWithOCSPCustomizer` configures mTLS, resolves `OCSPServer` (explicit or from CA `OCSPServer`; HTTPS requires `TLSProvider` -> `ErrTLSProviderRequiredHTTPS`), and chains `config.VerifyConnection` to query SHA-256 OCSP responses with:
  - Per-serial `sync.RWMutex`-protected cache bounded by `min(NextUpdate, ThisUpdate + MaxResponseAge)` (default `MaxResponseAge = 24h`, `Timeout = 10s`).
  - Delegated responder validation (`ExtKeyUsageOCSPSigning` + responder `NotBefore`/`NotAfter` window).
  - Freshness checks (`ErrOCSPThisUpdateInFuture`, `ErrOCSPResponseTooOld`, `ErrOCSPResponseExpired`) and status enforcement (`ErrCertificateRevoked`, `ErrCertificateUnknownOCSP`).

### 3.9 Testing Doubles & Benchmarks (`pkg/testing`)

- `NewMockSecurityAppHandler()` / `NewMockSecurityRouter()` / `NewMockSecurityHandler(method, url)` / `NewMockSecurityHandlerWithBody(method, url, body)` simulate a complete web framework without starting HTTP listeners. `MockSecurityHandler` implements both `SecurityHandler` and `TLSConnectionHandler`.
- `InMemoryUserDetailsManager{}.New(encoder)` + `.NewUser().WithUsername(...).WithPassword(...).WithAuthorities(...).Build()` manages `InMemoryUser` records with encoded passwords.
- `pkg/testing/security_benchmark_test.go` provides `BenchmarkSecurityFilterChain` scenarios (including `WithoutSecurity` baseline, permit-all, BasicAuth, FormLogin, PreAuth, multi-chain, etc.) consumed by `make benchmark` and `make benchmark-report`.

---

## 4. Coding Standards & Conventions

### Formatting & Linting (`.golangci.yml`, `.editorconfig`)

- **Indentation:** Tabs in `.go` and `Makefile`; 2 spaces in `.yml`, `.yaml`, `.json`, `.md`; LF line endings.
- **Formatters (`golangci-lint fmt`):** `gofmt`, `gofumpt` (`module-path: github.com/BeamFoundry/rays-web-security`, `extra.group-params: true`, `extra.clothe-returns: false`), and `goimports`.
- **Key enabled linters to keep in mind:**
  - `govet` (`enable-all: true`, including `fieldalignment` — order struct fields by descending alignment/pointer-first layout).
  - `grouper`: single grouped `import (...)` block per file.
  - `forbidigo`: `print`, `println`, and `fmt.Print*` are forbidden.
  - `wrapcheck`: external errors must be wrapped (`github.com/BeamFoundry/*` is ignored).
  - `nolintlint`: every `//nolint:<linter>` directive **must** specify exact linter name(s) and an explanation (`//nolint:revive // reason`).
  - `testpackage` (`skip-regexp: ^$`): tests in `pkg/*` use external `*_test` packages (with `export_test.go` inside the package to expose unexported hooks/seams for 100% coverage); internal packages (`internal/chain`, `internal/manager`, `internal/autoconfig`) follow existing test package structure.
  - `tagalign` (strict), `tagliatelle` (`json: snake`), `containedctx`, `contextcheck`, `exhaustive` (`default-signifies-exhaustive: true`), `errorlint`, `gosec` (`audit: true`, excluding `G104`), `gocritic`, `ginkgolinter`, `loggercheck`, `sloglint`, `usestdlibvars`, `unparam`, `unconvert`, `misspell` (US English).

### Project-Specific Go Idioms

- **Dot imports:** Idiomatic in this codebase for Rays and Rays Web Security packages (`. "github.com/BeamFoundry/rays/pkg/core"`, `. "github.com/BeamFoundry/rays/pkg/lang"`, `. "github.com/BeamFoundry/rays-web-security/pkg/core"`, etc.).
- **Method receivers:** Consistently named `this` across core/config/chain/manager/auth/password/rememberme packages (`p`/`c`/`m` in `pkg/certs` and `pkg/testing`).
- **Value-receiver constructors:** `MyType{}.New(...)` (with `//nolint:gocritic // Constructor` where struct size triggers `hugeParam`).
- **Stereotype reachability:** Keep every `Stereotype` struct reachable via `var _, _ = any(&MyType{}).(Stereotype)`.
- **Encapsulation:** Keep `@:"Inject"` fields unexported.
- **Pure-Go builds:** All packages and test binaries must compile with `CGO_ENABLED=0` (`make build-check`).
- **Workspace hygiene (`go.work`):** Do **not** add local `replace` directives to `go.mod`. Local sibling repositories (`../rays`, `../rays-fiber`, `../rays-echo`, etc.) resolve via a parent `go.work` file; `mod-check`, `build-check`, `vulncheck`, and release scripts enforce `GOWORK=off` to verify the standalone module graph.

### Testing Requirements

- **Exact 100% statement coverage is mandatory.** `make test` runs `scripts/check-coverage.awk` on `coverprofile.out` and fails if even a single statement is uncovered (no rounding to `100.0%`).
- **Test style:** Use **Ginkgo v2** + **Gomega** paired with `github.com/BeamFoundry/rays/pkg/testing` (`AddBeamFor`, `GetContainer`, `GetBeamScopedInstance`, `GetLogger`) and `rays-web-security/pkg/testing` mocks.
- **Global container hygiene:** `rays.ApplicationContext()` is process-global. Always reset the container (`GetContainer().Reset()`) between specs (e.g., in `BeforeEach` / `AfterEach` / `DeferCleanup`).
- **White-box test seams:** When testing unexported helpers or injecting fault hooks (such as `timeNow`, `systemCertPool`, `ocspCreateRequest`, `randReader`), expose them via `export_test.go` inside the package so `testpackage` passes without weakening production encapsulation.

---

## 5. Development Workflow & Makefile Targets

This repository uses a self-documenting `Makefile` (`.DEFAULT_GOAL := help`, `.NOTPARALLEL:`) aligned with the standard `rays` Makefile, plus repository-specific security filter chain benchmark targets. Run `make` or `make help` to view the live target list.

### Toolchain Prerequisites

- **Go 1.27+** (required by `go.mod`, including `go fix -diff`; `CGO_ENABLED=1` and a C toolchain are required for the default `--race` detector in `make test`).
- **`golangci-lint` v2** (configured by `.golangci.yml` `version: "2"` with linters and `gofmt`/`gofumpt`/`goimports` formatters).
- **`ginkgo` v2** (resolved automatically from `go.mod` via `go run github.com/onsi/ginkgo/v2/ginkgo`; override with `GINKGO=ginkgo`).

Key Make variables: `GO`, `GOLANGCI_LINT`, `GINKGO`, `GINKGO_FLAGS`, `GOVULNCHECK_VERSION`, `GOVULNCHECK`, `COVERPROFILE`, `BENCH_OUT` (default `benchmark.out`), `BENCH_TIME` (default `2s`). Release preflight targets accept `RELEASE_NO_FETCH=1` and `SKIP_VULNCHECK=1`; `make prepare-release` accepts `RELEASE_BRANCH`, `DROP_NEXT_RELEASES=1`, `RUN_CHECKS=1`, and `RELEASE_NO_FETCH=1`.

### Target Categories

#### Pre-commit (Mutating)

| Target | Command / Dependencies | Purpose |
| :--- | :--- | :--- |
| `make fix` | `go fix ./...` | Apply Go automated code fixes and modernizers (`cmd/fix`) |
| `make fmt` | `golangci-lint fmt ./...` | Format Go files using `.golangci.yml` formatters (`gofmt`, `gofumpt`, `goimports`) |
| `make tidy` | `go mod tidy` | Tidy `go.mod` and `go.sum` (opt-in; not run automatically by `pre-commit`) |
| `make pre-commit` | `fix` -> `fmt` | Run source-mutating pre-commit tasks in order |

#### Quality Gates (Read-Only — May Reject Code)

| Target | Command / Dependencies | Purpose |
| :--- | :--- | :--- |
| `make vet` | `go vet ./...` | Run Go static analysis |
| `make fmt-check` | `golangci-lint fmt --diff ./...` | Fail if any file diverges from `.golangci.yml` formatting |
| `make fix-check` | `go fix -diff ./...` | Fail if any `go fix` modernization is pending |
| `make mod-check` | `GOWORK=off go mod verify` + `go mod tidy -diff` | Verify module checksums and `go.mod`/`go.sum` tidiness without modifying files |
| `make lint` | `golangci-lint run ./...` | Run all linters configured in `.golangci.yml` |
| `make test` | `$(GINKGO) run $(GINKGO_FLAGS) --coverprofile=$(COVERPROFILE) ./...` + `scripts/check-coverage.awk` | Run all Ginkgo suites with `--race --covermode=atomic` and enforce **exact 100% statement coverage** |
| `make build-check` | `CGO_ENABLED=0 GOWORK=off` builds (`linux/amd64`, `darwin/arm64`, `windows/amd64`) + `go test -run='^$' ./...` | Verify cross-OS no-CGO production builds and test/benchmark compilation |
| `make vulncheck` | `GOWORK=off $(GOVULNCHECK) ./...` | Scan for reachable CVEs via `govulncheck` (requires network; pinned to `GOVULNCHECK_VERSION`) |
| `make check` | `vet` -> `fmt-check` -> `fix-check` -> `mod-check` -> `lint` -> `test` | Complete offline read-only CI / code-rejection gate |

#### Release Preflight (Read-Only)

Backed by `scripts/release-preflight.sh` (sharing helpers in `scripts/release-lib.sh`, running with `export GOWORK=off`):

| Target | Command / Dependencies | Purpose |
| :--- | :--- | :--- |
| `make prerelease` | `scripts/release-preflight.sh prerelease` | Preflight before cutting an RC on `next`: enforces clean `next` == `origin/next`, non-shallow history, full `origin/main` -> `next` commit sync (`git cherry` + `-x` trailers) and `go.mod` non-regression, runs `check`, `build-check`, and `vulncheck`, and reports `deps-outdated` + commits since last root tag |
| `make release` | `scripts/release-preflight.sh release` | Preflight before cutting a stable release on `main`: enforces clean `main` == `origin/main`, rejects disallowed dev dependency versions (SemVer prereleases, direct pseudo-versions, local-path replaces unless marked with exact `// x-release-please-version`), runs `check`, `build-check`, and `vulncheck`, and reports `deps-outdated`, `main` <-> `next` sync, and commits since last root tag |

#### Release Promotion (Mutating)

Backed by `scripts/prepare-release.sh` (sharing helpers in `scripts/release-lib.sh`, running with `export GOWORK=off`):

| Target | Command / Dependencies | Purpose |
| :--- | :--- | :--- |
| `make prepare-release` | `scripts/prepare-release.sh` | Create a local promotion branch (default `release/vX.Y.Z` derived from `.release-please-next-manifest.json`, else `release/prepare-main`) from `origin/next` rebased linearly onto `origin/main` (`--no-update-refs`), auditing `main` -> `next` sync, `go.mod` dev versions, and tree equivalence; supports `DROP_NEXT_RELEASES=1` and `RUN_CHECKS=1` without modifying `main`, `next`, or pushing to `origin` |

#### Informative (Non-Gating)

| Target | Command / Dependencies | Purpose |
| :--- | :--- | :--- |
| `make benchmark` | `go test -run='^$' -bench=. -benchmem -benchtime="$$BENCH_TIME" ./pkg/testing` -> `BENCH_OUT` | Run security filter chain Go benchmarks and atomically save results to `BENCH_OUT` (default `benchmark.out`) |
| `make benchmark-report` | Parses `BENCH_OUT` (auto-runs `make benchmark` if missing) | Display formatted ASCII overhead table (`ns/op`, overhead vs `WithoutSecurity`, `req/s`, `B/op`, `allocs/op`) |
| `make coverage` | `go tool cover -func=$(COVERPROFILE)` (auto-regenerates if missing/stale) | Print per-function and total statement coverage without enforcing 100% |
| `make deps-outdated` | `GOWORK=off go list -m -u` (direct deps) | List direct `go.mod` dependencies with newer versions available |

#### General & Workflow

| Target | Command / Dependencies | Purpose |
| :--- | :--- | :--- |
| `make` / `make help` | Built-in `awk` help printer | Display categorized targets and descriptions |
| `make all` | `check` | Alias for the full read-only verification suite |
| `make validate` | `pre-commit` -> `vet` -> `mod-check` -> `lint` -> silent `test` | Primary local/agent verification loop (prints Ginkgo output only on failure or uncovered statements) |
| `make clean` | Removes `$(COVERPROFILE)`, `coverage.txt`, `$(BENCH_OUT)`, `$(BENCH_OUT).tmp.*` | Clean generated coverage and benchmark artifacts |

### Dual-Branch & Release Workflow (`main` / `next`)

- **Conventional Commits** (`feat:`, `fix:`, `perf:`, `chore:`, `feat!:`, etc.) drive automated versioning via `release-please` (`.github/workflows/release.yml`).
- **`main`** holds stable releases (`vX.Y.Z`, tracked in `.release-please-manifest.json`), Dependabot dependency updates, hotfixes, and automatic Hugo docs deployment (`.github/workflows/hugo.yml`).
- **`next`** holds pre-releases (`vX.Y.Z-rc.N`, tracked in `.release-please-next-manifest.json`, `skip-changelog: true`), active feature development, breaking changes, and `rays` prerelease/release upgrades.
- **Syncing `main` -> `next`:** Always cherry-pick hotfixes and Dependabot commits from `main` onto `next` using `git cherry-pick -x <sha>` (never rebase `next` across published RC tags). Keep the `(cherry picked from commit ...)` trailer — including with `git commit --allow-empty` if `next` already carries the newer version — so `make prerelease` and `make prepare-release` recognize the commit as synced even after `go.mod`/`go.sum` conflict resolution.
- **Dependency update discipline (`go.mod` / `go.sum`):** Because Dependabot targets `main`, avoid bumping shared third-party dependencies directly on `next` or feature branches. Before upgrading `github.com/BeamFoundry/rays` on `next`:
  1. Sync any pending Dependabot commits from `origin/main` onto `next` via `git cherry-pick -x`.
  2. If the target `rays` release requires newer shared dependencies via Go MVS (for example `ginkgo/v2` or `gomega`), bump those shared dependencies on `main` first (`GOWORK=off go get ... && GOWORK=off go mod tidy`), push `main`, and `git cherry-pick -x` that commit onto `next`.
  3. Upgrade only `github.com/BeamFoundry/rays` on your `next` branch so the diff in `go.mod`/`go.sum` stays isolated to `rays` and avoids future merge/cherry-pick conflicts with Dependabot.
- **Promoting `next` -> `main`:** Run `make prepare-release` (optionally with `RUN_CHECKS=1`), review the linear promotion branch, fast-forward local `main` (`git checkout main && git merge --ff-only <branch> && git push origin main`), run `make release` before merging the `release-please` PR on GitHub, and delete the temporary promotion branch.
- **Documentation:** Update `docs/content/docs/` (and `README.md` where applicable) when changing public APIs or security behavior. Do not commit generated `docs/public/` output.

### Recommended Agent Workflow

1. **Iterate with focused checks:** Run targeted package suites (e.g., `go run github.com/onsi/ginkgo/v2/ginkgo run ./internal/chain`) or individual gates (`make test`, `make lint`, `make vet`) while editing.
2. **Validate before finishing:** Run `make validate` and `make build-check` before reporting completion or committing. Run `make tidy` only when dependencies intentionally change.
3. **Audit performance-sensitive changes:** When modifying `internal/chain`, `internal/manager`, `pkg/config`, or `pkg/core` request paths, run `make benchmark-report` before and after to ensure no unexpected hot-path allocation regressions.
4. **Respect linter & coverage gates:** Maintain exact 100% statement coverage across all packages and never add blanket `//nolint` directives.
5. **Clean up artifacts:** Run `make clean` if you want to remove generated `coverprofile.out`, `coverage.txt`, or `benchmark.out` files.
