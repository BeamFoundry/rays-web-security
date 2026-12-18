package chain

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode"

	. "github.com/BeamFoundry/rays/pkg/core"
	. "github.com/BeamFoundry/rays/pkg/lang"

	. "github.com/BeamFoundry/rays-web-security/pkg/auth"
	. "github.com/BeamFoundry/rays-web-security/pkg/config"
	. "github.com/BeamFoundry/rays-web-security/pkg/core"
)

const (
	defaultServerName     = "primary"
	serverPrefixSeparator = "."

	errInvalidSecurityEnginePrefix   = "InvalidSecurityEnginePrefix"
	errDuplicateSecurityEngine       = "DuplicateSecurityEngine"
	errAmbiguousSecurityEnginePrefix = "AmbiguousSecurityEnginePrefix"
	errInvalidSecurityServer         = "InvalidSecurityServer"
	errAmbiguousSecurityServer       = "AmbiguousSecurityServer"
	errInvalidServerName             = "InvalidServerName"
	errAmbiguousServerName           = "AmbiguousServerName"
)

var (
	defaultSecurityActionNextName = DefaultSecurityFilterAction{}.New().NEXT.Name()
	defaultPermitAllHttpSecurity  = (&HttpSecurityBuilder{}).AnyRequest().PermitAll().Build()
	sessionCreationPolicies       = SessionCreationPolicy{}.New()
)

type DefaultSecurityFilterChain struct {
	Component
	logger                Logging                    `@:"Inject"`
	securityContextHolder SecurityContextHolder      `@:"Inject"`
	httpSecurity          map[string][]*HttpSecurity `@:"Inject{GroupBy=Server,Default=primary}"`
	engines               []SecurityEngine           `@:"Inject"`
	prefixes              []string
}

var _, _ = any(&DefaultSecurityFilterChain{}).(Stereotype)

var (
	_ SecurityFilterChain = &DefaultSecurityFilterChain{}
	_ BeamPostConstruct   = &DefaultSecurityFilterChain{}
)

//nolint:gocritic // Rays value-receiver constructor idiom
func (this DefaultSecurityFilterChain) New() *DefaultSecurityFilterChain {
	this.httpSecurity = make(map[string][]*HttpSecurity)
	return &this
}

func validateEnginePrefix(prefix string) Error {
	if prefix == "" ||
		strings.IndexFunc(prefix, unicode.IsSpace) != -1 ||
		strings.HasPrefix(prefix, serverPrefixSeparator) ||
		strings.HasSuffix(prefix, serverPrefixSeparator) ||
		strings.Contains(prefix, serverPrefixSeparator+serverPrefixSeparator) {
		return NewError(
			errInvalidSecurityEnginePrefix,
			fmt.Sprintf("SecurityEngine prefix %q must be non-empty, contain no whitespace, and have no leading, trailing, or empty dot-separated segments", prefix),
		)
	}
	return nil
}

func matchesPrefix(serverName, prefix string) bool {
	if len(serverName) <= len(prefix)+1 || !strings.HasPrefix(serverName, prefix) || serverName[len(prefix)] != '.' {
		return false
	}
	return strings.TrimSpace(serverName[len(prefix)+1:]) != ""
}

func (this *DefaultSecurityFilterChain) matchesAnyPrefix(serverName string) bool {
	for _, prefix := range this.prefixes {
		if matchesPrefix(serverName, prefix) {
			return true
		}
	}
	return false
}

// PostConstruct implements [BeamPostConstruct].
func (this *DefaultSecurityFilterChain) PostConstruct() Error {
	prefixes := make([]string, 0, len(this.engines))
	for _, engine := range this.engines {
		prefix := engine.ServerPrefix()
		if err := validateEnginePrefix(prefix); err != nil {
			return err
		}
		prefixes = append(prefixes, prefix)
	}

	slices.Sort(prefixes)
	for i := 1; i < len(prefixes); i++ {
		if prefixes[i] == prefixes[i-1] {
			return NewError(errDuplicateSecurityEngine, fmt.Sprintf("Duplicate SecurityEngine prefix %q", prefixes[i]))
		}
	}
	for i := range prefixes {
		for j := i + 1; j < len(prefixes); j++ {
			if matchesPrefix(prefixes[j], prefixes[i]) {
				return NewError(
					errAmbiguousSecurityEnginePrefix,
					fmt.Sprintf("SecurityEngine prefix %q shadows prefix %q", prefixes[i], prefixes[j]),
				)
			}
		}
	}
	this.prefixes = prefixes

	return this.validateAndNormalizeHttpSecurity()
}

func hasFallbackPolicy(securities []*HttpSecurity) bool {
	for _, httpSecurity := range securities {
		if len(httpSecurity.Matchers()) == 0 {
			return true
		}
	}
	return false
}

func mergeHttpSecurities(normalized map[string][]*HttpSecurity, target string, securities []*HttpSecurity) Error {
	if existing := normalized[target]; len(existing) > 0 && hasFallbackPolicy(existing) && hasFallbackPolicy(securities) {
		return NewError(
			errAmbiguousSecurityServer,
			fmt.Sprintf("Conflicting fallback HttpSecurity policies merged for server %q; at most one matcherless HttpSecurity may exist per server", target),
		)
	}
	normalized[target] = append(normalized[target], securities...)
	return nil
}

func (this *DefaultSecurityFilterChain) validateAndNormalizeHttpSecurity() Error {
	keys := make([]string, 0, len(this.httpSecurity))
	for k := range this.httpSecurity {
		if strings.TrimSpace(k) == "" {
			return NewError(
				errInvalidSecurityServer,
				fmt.Sprintf("HttpSecurity server %q must not be empty or whitespace-only", k),
			)
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)

	switch len(this.prefixes) {
	case 0:
		return nil
	case 1:
		prefix := this.prefixes[0]
		keyOrder := func(k string) int {
			if matchesPrefix(k, prefix) {
				return 0
			}
			return 1
		}
		slices.SortFunc(keys, func(a, b string) int {
			if diff := cmp.Compare(keyOrder(a), keyOrder(b)); diff != 0 {
				return diff
			}
			return cmp.Compare(a, b)
		})
		normalized := make(map[string][]*HttpSecurity, len(this.httpSecurity))
		for _, key := range keys {
			securities := this.httpSecurity[key]
			var target string
			switch {
			case matchesPrefix(key, prefix):
				target = key
			case key == defaultServerName:
				target = prefix + serverPrefixSeparator + defaultServerName
				this.logger.Debug("Binding default HttpSecurity server to sole registered engine", "from", key, "to", target)
			case !strings.ContainsRune(key, '.'):
				target = prefix + serverPrefixSeparator + key
				this.logger.Warn("HttpSecurity uses unprefixed Server name; prefer the engine-specific derived Server attribute", "server", key, "boundTo", target, "enginePrefix", prefix)
			default:
				return NewError(
					errInvalidSecurityServer,
					fmt.Sprintf("HttpSecurity server %q does not match registered engine prefix %q", key, prefix),
				)
			}
			if err := mergeHttpSecurities(normalized, target, securities); err != nil {
				return err
			}
		}
		this.httpSecurity = normalized
		return nil
	default:
		registered := strings.Join(this.prefixes, ", ")
		for _, key := range keys {
			if this.matchesAnyPrefix(key) {
				continue
			}
			if !strings.ContainsRune(key, '.') {
				return NewError(
					errAmbiguousSecurityServer,
					fmt.Sprintf("HttpSecurity server %q is ambiguous with multiple registered engines (%s); use a qualified Server name with a registered engine prefix (recommended: a framework-specific derived Server attribute)", key, registered),
				)
			}
			return NewError(
				errInvalidSecurityServer,
				fmt.Sprintf("HttpSecurity server %q does not match any registered engine prefix (%s)", key, registered),
			)
		}
		return nil
	}
}

func (this *DefaultSecurityFilterChain) resolveServerName(serverName string) (string, Error) {
	if strings.TrimSpace(serverName) == "" {
		return "", NewError(errInvalidServerName, "Server name must not be empty")
	}

	switch len(this.prefixes) {
	case 0:
		return serverName, nil
	case 1:
		prefix := this.prefixes[0]
		if matchesPrefix(serverName, prefix) {
			return serverName, nil
		}
		if !strings.ContainsRune(serverName, '.') {
			resolved := prefix + serverPrefixSeparator + serverName
			this.logger.Warn("SecurityFilterChain received unprefixed server name; normalizing to sole registered engine", "server", serverName, "resolved", resolved, "enginePrefix", prefix)
			return resolved, nil
		}
		return "", NewError(
			errInvalidServerName,
			fmt.Sprintf("Server name %q does not match registered engine prefix %q", serverName, prefix),
		)
	default:
		if this.matchesAnyPrefix(serverName) {
			return serverName, nil
		}
		registered := strings.Join(this.prefixes, ", ")
		if !strings.ContainsRune(serverName, '.') {
			return "", NewError(
				errAmbiguousServerName,
				fmt.Sprintf("Server name %q is ambiguous with multiple registered engines (%s); pass a prefixed server name", serverName, registered),
			)
		}
		return "", NewError(
			errInvalidServerName,
			fmt.Sprintf("Server name %q does not match any registered engine prefix (%s)", serverName, registered),
		)
	}
}

// HasHttpSecurity implements [SecurityFilterChain].
func (this *DefaultSecurityFilterChain) HasHttpSecurity(serverName string) (bool, Error) {
	resolvedServerName, err := this.resolveServerName(serverName)
	if err != nil {
		return false, err
	}
	return len(this.httpSecurity[resolvedServerName]) > 0, nil
}

// Initialize implements [SecurityFilterChain].
func (this *DefaultSecurityFilterChain) Initialize(serverName string, app SecurityAppHandler) Error {
	resolvedServerName, err := this.resolveServerName(serverName)
	if err != nil {
		return err
	}

	httpSecurities := this.httpSecurity[resolvedServerName]

	// Initialize SecurityContextHolder
	app.Use(func(handler SecurityHandler) error {
		this.securityContextHolder.ClearContext()
		ctx := DefaultSecurityContext{}.New(AnonymousAuthenticationToken{}.New())
		this.currentHttpSecurity(resolvedServerName, httpSecurities, ctx, handler.Path())
		this.securityContextHolder.SetContext(ctx)
		return handler.Next()
	})

	// Enable Session
	app.EnableSession(func(handler SecurityHandler) bool {
		httpSecurity := this.currentHttpSecurity(resolvedServerName, httpSecurities, this.securityContextHolder.GetContext(), handler.Path())
		switch httpSecurity.SessionCreationPolicy() {
		case sessionCreationPolicies.ALWAYS:
			return false
		case sessionCreationPolicies.IF_REQUIRED:
			if app.HasSession(handler) {
				return false
			}
			return !httpSecurity.HasSessionAwareFilter()
		case sessionCreationPolicies.NEVER:
			return !app.HasSession(handler)
		default:
			return true
		}
	})

	// Enable Csrf
	app.EnableCsrf(func(handler SecurityHandler) bool {
		httpSecurity := this.currentHttpSecurity(resolvedServerName, httpSecurities, this.securityContextHolder.GetContext(), handler.Path())
		return httpSecurity.Csrf().Disabled()
	})

	// Authentication
	app.Use(func(handler SecurityHandler) error {
		ctx := this.securityContextHolder.GetContext()
		httpSecurity := this.currentHttpSecurity(resolvedServerName, httpSecurities, ctx, handler.Path())
		isStateless := httpSecurity.SessionCreationPolicy() == sessionCreationPolicies.STATELESS
		// Session
		if !isStateless && app.HasSession(handler) {
			if authentication, ok := handler.SessionValue("authentication").(Authentication); ok {
				this.logger.Debug("Got Authentication from session")
				ctx.SetAuthentication(authentication)
				return handler.Next()
			}
		}
		// RememberMe
		if rememberMe, ok := httpSecurity.RememberMeService().Get(); ok {
			this.logger.Trace("Found RememberMe Service")
			var authentication Authentication
			//nolint:errcheck,gocritic // Error will be nil
			Try(func() {
				authentication = RaiseVal(rememberMe.AutoLogin(handler))
			}, /* CatchName("RememberMeError", func(e Error) Error {
				e.LogError()
				return nil
			})*/
			)
			if authentication != nil {
				this.logger.Debug("RememberMe Service return an authentication")
				if !isStateless {
					handler.SetSessionValue("authentication", authentication)
				}
				ctx.SetAuthentication(authentication)
				return handler.Next()
			}
		}
		ex := this.authenticationFilter(httpSecurity, handler)
		if this.traceEnabled() {
			this.logger.Trace("Authentication returned", "action", ex.Action())
		}
		return ex.Handle(handler)
	})

	// Authorization
	app.Use(func(handler SecurityHandler) error {
		ctx := this.securityContextHolder.GetContext()
		httpSecurity := this.currentHttpSecurity(resolvedServerName, httpSecurities, ctx, handler.Path())
		ex := this.authorizationFilter(httpSecurity, ctx, handler)
		app.PostAuthorizationFilter(handler)
		if this.traceEnabled() {
			this.logger.Trace("Authorization returned", "action", ex.Action())
		}
		return ex.Handle(handler)
	})

	// TODO: With a SecurityEndpointRegistration interface, only if no matchers ???
	for _, httpSecurity := range httpSecurities {
		for _, filter := range httpSecurity.Filters() {
			if register, ok := filter.(SecurityEndpointRegistration); ok {
				this.logger.Debug("Found a SecurityEndpointRegistration")
				register.RegisterSecurityEndpoint(app)
			}
		}
	}
	return nil
}

func (this *DefaultSecurityFilterChain) currentHttpSecurity(serverName string, httpSecurities []*HttpSecurity, ctx SecurityContext, path string) *HttpSecurity {
	if defaultCtx, ok := ctx.(*DefaultSecurityContext); ok {
		if defaultCtx.httpSecurity != nil && defaultCtx.httpSecurityServer == serverName && defaultCtx.httpSecurityPath == path {
			return defaultCtx.httpSecurity
		}
		httpSecurity := this.findHttpSecurity(httpSecurities, path)
		defaultCtx.httpSecurity = httpSecurity
		defaultCtx.httpSecurityServer = serverName
		defaultCtx.httpSecurityPath = path
		return httpSecurity
	}
	return this.findHttpSecurity(httpSecurities, path)
}

func (this *DefaultSecurityFilterChain) findHttpSecurity(httpSecurities []*HttpSecurity, path string) *HttpSecurity {
	for _, httpSecurity := range httpSecurities {
		for _, matcher := range httpSecurity.Matchers() {
			if matcher.MatchString(path) {
				//+ this.logger.Trace("Found an httpSecurity with a matcher for this path, using it")
				return httpSecurity
			}
		}
	}

	for _, httpSecurity := range httpSecurities {
		if len(httpSecurity.Matchers()) == 0 {
			//+ this.logger.Trace("Found an httpSecurity without any matcher, using it")
			return httpSecurity
		}
	}

	this.logger.Debug("No matching httpSecurity found, creating one")
	return defaultPermitAllHttpSecurity
}

func (this *DefaultSecurityFilterChain) authenticationFilter(httpSecurity *HttpSecurity, handler SecurityHandler) SecurityFilterChainException {
	filters := httpSecurity.Filters()
	for _, filter := range filters {
		ex := filter.Authenticate(handler)
		if ex.Action() != defaultSecurityActionNextName {
			return ex
		}
		if this.securityContextHolder.GetContext().GetAuthentication().IsAuthenticated() {
			break
		}
	}
	return DefaultSecurityFilterChainException{}.Next()
}

func (this *DefaultSecurityFilterChain) authorizationFilter(httpSecurity *HttpSecurity, ctx SecurityContext, handler SecurityHandler) SecurityFilterChainException {
	var ex SecurityFilterChainException
	switch {
	case this.allow(httpSecurity, ctx, handler):
		ex = DefaultSecurityFilterChainException{}.Next()
	case ctx.GetAuthentication().IsAuthenticated():
		ex = DefaultSecurityFilterChainException{}.ReportError(NewError("HttpException", "Unauthorized"), 403)
	default:
		// TODO: Maybe retry each filters to authenticate and if one returns an error
		// use the corresponding AuthenticationRequired method, or the last one if all returns next.
		filters := httpSecurity.Filters()
		if len(filters) == 0 {
			ex = DefaultSecurityFilterChainException{}.ReportError(NewError("HttpException", "Authentication Required"), http.StatusUnauthorized)
		} else {
			ex = filters[len(filters)-1].AuthenticationRequired(handler)
		}
	}
	return ex
}

func (this *DefaultSecurityFilterChain) getAuthorizedHttpRequest(httpSecurity *HttpSecurity, ctx SecurityContext, handler SecurityHandler) *AuthorizedHttpRequest {
	for _, request := range httpSecurity.AuthorizedHTTPRequests() {
		if request.Matcher().Match(handler.Method(), handler.Path()) {
			ctx.SetHTTPPolicyDebugValue(request.DebugValue())
			return request
		}
	}
	return nil
}

func (this *DefaultSecurityFilterChain) getDefaultHttpPolicy(httpSecurity *HttpSecurity, ctx SecurityContext) *HttpPolicy {
	policy := httpSecurity.DefaultHTTPPolicy()
	ctx.SetHTTPPolicyDebugValue(policy.DebugValue())
	return policy
}

func (this *DefaultSecurityFilterChain) traceEnabled() bool {
	return this.logger.Handler().Enabled(context.Background(), LevelTrace)
}

func (this *DefaultSecurityFilterChain) allow(httpSecurity *HttpSecurity, ctx SecurityContext, handler SecurityHandler) bool {
	auth := ctx.GetAuthentication()
	if request := this.getAuthorizedHttpRequest(httpSecurity, ctx, handler); request != nil {
		if request.Policy().Allow(auth) {
			if this.traceEnabled() {
				this.logger.Trace("Policy Allow", "method", handler.Method(), "path", handler.Path(), "policy", request.Policy(), "matcher", request.Matcher())
			}
			return true
		}
		if this.traceEnabled() {
			this.logger.Trace("Policy Deny", "method", handler.Method(), "path", handler.Path(), "policy", request.Policy())
		}
		return false
	}
	policy := this.getDefaultHttpPolicy(httpSecurity, ctx)
	if policy.Allow(auth) {
		if this.traceEnabled() {
			this.logger.Trace("Default Policy Allow", "method", handler.Method(), "path", handler.Path(), "policy", policy)
		}
		return true
	}
	if this.traceEnabled() {
		this.logger.Trace("Default Policy Deny", "method", handler.Method(), "path", handler.Path(), "policy", policy)
	}
	return false
}
