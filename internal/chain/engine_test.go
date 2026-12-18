package chain_test

import (
	"encoding/base64"
	"net/url"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	. "github.com/BeamFoundry/rays/pkg/core"
	. "github.com/BeamFoundry/rays/pkg/lang"
	. "github.com/BeamFoundry/rays/pkg/testing"
	. "github.com/BeamFoundry/rays/pkg/web"

	_ "github.com/BeamFoundry/rays-web-security/internal/autoconfig"
	. "github.com/BeamFoundry/rays-web-security/internal/chain"

	. "github.com/BeamFoundry/rays-web-security/pkg/config"
	. "github.com/BeamFoundry/rays-web-security/pkg/core"
	. "github.com/BeamFoundry/rays-web-security/pkg/testing"
)

type TestFiberServer interface {
	Server
	_TestFiberServer()
}

type TestFiberServerEvaluator struct {
	TestFiberServer
}

type TestEchoServer interface {
	Server
	_TestEchoServer()
}

type TestEchoServerEvaluator struct {
	TestEchoServer
}

var (
	_, _ = any(&TestFiberServerEvaluator{}).(DerivedBeamAttributeEvaluator)
	_, _ = any(&TestEchoServerEvaluator{}).(DerivedBeamAttributeEvaluator)
)

func (this *TestFiberServerEvaluator) EvaluateBeamAttribute(beam Beam) (string, Error) {
	vals, err := DefaultTypeCache.ParseForInterface[TestFiberServer](beam.AnnotatedType())
	if err != nil {
		return "", err
	}
	return vals.GetOrDefault("Name", "primary"), nil
}

func (this *TestFiberServerEvaluator) EvaluateParentBeamAttribute(beam Beam) (string, Error) {
	return "rays.fiber." + beam.Attributes()["TestFiberServer"], nil
}

func (this *TestEchoServerEvaluator) EvaluateBeamAttribute(beam Beam) (string, Error) {
	vals, err := DefaultTypeCache.ParseForInterface[TestEchoServer](beam.AnnotatedType())
	if err != nil {
		return "", err
	}
	return vals.GetOrDefault("Name", "primary"), nil
}

func (this *TestEchoServerEvaluator) EvaluateParentBeamAttribute(beam Beam) (string, Error) {
	return "rays.echo." + beam.Attributes()["TestEchoServer"], nil
}

type testSecurityEngine struct {
	prefix string
}

var _ SecurityEngine = &testSecurityEngine{}

func (e *testSecurityEngine) ServerPrefix() string {
	return e.prefix
}

type testFiberAppProviderService struct {
	Service
	app         *MockSecurityAppHandler
	chain       Optional[SecurityFilterChain] `@:"Inject"`
	hasSecurity bool
}

var (
	_ SecurityEngine    = &testFiberAppProviderService{}
	_ BeamPostConstruct = &testFiberAppProviderService{}
)

func (p *testFiberAppProviderService) ServerPrefix() string {
	return "rays.fiber"
}

func (p *testFiberAppProviderService) PostConstruct() Error {
	if chain, ok := p.chain.Get(); ok {
		hasSecurity, err := chain.HasHttpSecurity("rays.fiber.primary")
		if err != nil {
			return err
		}
		if hasSecurity {
			p.hasSecurity = true
			p.app = NewMockSecurityAppHandler()
			return chain.Initialize("rays.fiber.primary", p.app)
		}
	}
	return nil
}

type testMultiServerConfig struct {
	Configuration
}

func (c *testMultiServerConfig) PrimarySecurity() *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AuthorizedHTTPRequests().
		Paths("/admin/**").HasRole("ADMIN").
		And().
		AnyRequest().PermitAll().
		Basic().
		Build()
}

func (c *testMultiServerConfig) ApiSecurity(
	_ struct {
		Server `Name:"api"`
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AuthorizedHTTPRequests().
		Paths("/api/**").HasRole("USER").
		And().
		AnyRequest().DenyAll().
		Basic().
		Build()
}

type testFiberServersConfig struct {
	Configuration
}

func (c *testFiberServersConfig) FiberPrimarySecurity(
	_ struct {
		TestFiberServer
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AuthorizedHTTPRequests().
		Paths("/fiber-admin/**").HasRole("ADMIN").
		And().
		AnyRequest().PermitAll().
		Basic().
		Build()
}

func (c *testFiberServersConfig) FiberApiSecurity(
	_ struct {
		TestFiberServer `Name:"api"`
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AuthorizedHTTPRequests().
		Paths("/fiber-api/**").HasRole("USER").
		And().
		AnyRequest().DenyAll().
		Basic().
		Build()
}

type testFiberPrimaryOnlyConfig struct {
	Configuration
}

func (c *testFiberPrimaryOnlyConfig) FiberPrimarySecurity(
	_ struct {
		TestFiberServer
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AuthorizedHTTPRequests().
		Paths("/fiber-admin/**").HasRole("ADMIN").
		And().
		AnyRequest().PermitAll().
		Basic().
		Build()
}

type testMixedFiberAndUnannotatedConfig struct {
	Configuration
}

func (c *testMixedFiberAndUnannotatedConfig) FiberApiMatcherSecurity(
	_ struct {
		TestFiberServer
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		Match("/api/**").
		AnyRequest().HasRole("ADMIN").
		Basic().
		Build()
}

func (c *testMixedFiberAndUnannotatedConfig) UnannotatedCatchAllSecurity() *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AuthorizedHTTPRequests().
		Paths("/protected/**").HasRole("USER").
		And().
		AnyRequest().PermitAll().
		Basic().
		Build()
}

type testEchoServersConfig struct {
	Configuration
}

func (c *testEchoServersConfig) EchoPrimarySecurity(
	_ struct {
		TestEchoServer
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AuthorizedHTTPRequests().
		Paths("/echo-admin/**").HasRole("ADMIN").
		And().
		AnyRequest().PermitAll().
		Basic().
		Build()
}

func (c *testEchoServersConfig) EchoApiSecurity(
	_ struct {
		TestEchoServer `Name:"api"`
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AuthorizedHTTPRequests().
		Paths("/echo-api/**").HasRole("USER").
		And().
		AnyRequest().DenyAll().
		Basic().
		Build()
}

type testUnknownPrefixConfig struct {
	Configuration
}

func (c *testUnknownPrefixConfig) UnknownEngineSecurity(
	_ struct {
		Server `Name:"rays.gin.primary"`
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AnyRequest().Authenticated().
		Basic().
		Build()
}

type testEmptySuffixConfig struct {
	Configuration
}

func (c *testEmptySuffixConfig) EmptySuffixSecurity(
	_ struct {
		Server `Name:"rays.fiber."`
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AnyRequest().Authenticated().
		Basic().
		Build()
}

type testUnannotatedOnlyConfig struct {
	Configuration
}

func (c *testUnannotatedOnlyConfig) DefaultSecurity() *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AuthorizedHTTPRequests().
		Paths("/secret/**").HasRole("ADMIN").
		And().
		AnyRequest().PermitAll().
		Basic().
		Build()
}

type testBareApiOnlyConfig struct {
	Configuration
}

func (c *testBareApiOnlyConfig) BareApiSecurity(
	_ struct {
		Server `Name:"api"`
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AuthorizedHTTPRequests().
		Paths("/legacy-api/**").HasRole("ADMIN").
		And().
		AnyRequest().PermitAll().
		Basic().
		Build()
}

type testWhitespaceServerConfig struct {
	Configuration
}

func (c *testWhitespaceServerConfig) WhitespaceSecurity(
	_ struct {
		Server `Name:" "`
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AnyRequest().Authenticated().
		Basic().
		Build()
}

type testConflictingFallbackApiConfig struct {
	Configuration
}

func (c *testConflictingFallbackApiConfig) LegacyApiFallback(
	_ struct {
		Server `Name:"api"`
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AnyRequest().PermitAll().
		Basic().
		Build()
}

func (c *testConflictingFallbackApiConfig) FiberApiFallback(
	_ struct {
		TestFiberServer `Name:"api"`
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AnyRequest().DenyAll().
		Basic().
		Build()
}

type testConflictingFallbackPrimaryConfig struct {
	Configuration
}

func (c *testConflictingFallbackPrimaryConfig) UnannotatedFallback() *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AnyRequest().PermitAll().
		Basic().
		Build()
}

func (c *testConflictingFallbackPrimaryConfig) FiberPrimaryFallback(
	_ struct {
		TestFiberServer
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AnyRequest().DenyAll().
		Basic().
		Build()
}

type testOverlappingMatchersConfig struct {
	Configuration
}

func (c *testOverlappingMatchersConfig) BareApiMatcher(
	_ struct {
		Server `Name:"api"`
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		Match("/shared/**").
		AnyRequest().PermitAll().
		Basic().
		Build()
}

func (c *testOverlappingMatchersConfig) FiberApiMatcher(
	_ struct {
		TestFiberServer `Name:"api"`
	},
) *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		Match("/shared/**").
		AnyRequest().HasRole("ADMIN").
		Basic().
		Build()
}

func expectHasHttpSecurity(chain SecurityFilterChain, serverName string, expected bool) {
	GinkgoHelper()
	has, err := chain.HasHttpSecurity(serverName)
	Expect(err).NotTo(HaveOccurred())
	Expect(has).To(Equal(expected))
}

func expectHasHttpSecurityError(chain SecurityFilterChain, serverName, errName string) {
	GinkgoHelper()
	has, err := chain.HasHttpSecurity(serverName)
	Expect(has).To(BeFalse())
	Expect(err).To(HaveOccurred())
	Expect(err.Name()).To(Equal(errName))
}

func basicAuthHeader(username, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
}

func executePath(app *MockSecurityAppHandler, rawURL, authHeader string) error {
	handler := NewMockSecurityHandler(HttpMethods.GET, ValErr(url.Parse(rawURL)))
	if authHeader != "" {
		handler.SetHeader("Authorization", authHeader)
	}
	return app.Execute(handler)
}

var _ = Describe("SecurityFilterChain Multi-Engine Support", func() {
	BeforeEach(func() {
		AddBeamFor(&UserDetailsServiceConfiguration{})
		GetContainer().EnableScanning()
	})

	Context("With 0 registered engines", func() {
		BeforeEach(func() {
			AddBeamFor(&testMultiServerConfig{})
			Expect(GetContainer().Initialize()).NotTo(HaveOccurred())
		})

		It("keeps primary and named Server bindings working unchanged", func() {
			chain := GetBeamDefaultInstance[SecurityFilterChain]()
			expectHasHttpSecurity(chain, "primary", true)
			expectHasHttpSecurity(chain, "api", true)
			expectHasHttpSecurity(chain, "unknown", false)
			expectHasHttpSecurityError(chain, "", "InvalidServerName")

			primaryApp := NewMockSecurityAppHandler()
			Expect(chain.Initialize("primary", primaryApp)).NotTo(HaveOccurred())
			Expect(executePath(primaryApp, "http://www.example.com/public", "")).NotTo(HaveOccurred())
			Expect(executePath(primaryApp, "http://www.example.com/admin/panel", "")).To(HaveOccurred())
			Expect(executePath(primaryApp, "http://www.example.com/admin/panel", basicAuthHeader("admin", "admin"))).NotTo(HaveOccurred())

			apiApp := NewMockSecurityAppHandler()
			Expect(chain.Initialize("api", apiApp)).NotTo(HaveOccurred())
			Expect(executePath(apiApp, "http://www.example.com/api/items", "")).To(HaveOccurred())
			Expect(executePath(apiApp, "http://www.example.com/api/items", basicAuthHeader("user", "user"))).NotTo(HaveOccurred())
		})

		It("rejects empty or whitespace server names in Initialize without mutating app", func() {
			chain := GetBeamDefaultInstance[SecurityFilterChain]()
			app := NewMockSecurityAppHandler()

			err := chain.Initialize("", app)
			Expect(err).To(HaveOccurred())
			Expect(err.Name()).To(Equal("InvalidServerName"))
			Expect(*app.Middlewares).To(BeEmpty())

			err = chain.Initialize("   ", app)
			Expect(err).To(HaveOccurred())
			Expect(err.Name()).To(Equal("InvalidServerName"))
			Expect(*app.Middlewares).To(BeEmpty())
		})
	})

	Context("With whitespace-only Server annotation", func() {
		It("fails fast with 0 registered engines", func() {
			AddBeamFor(&testWhitespaceServerConfig{})
			Expect(GetContainer().Initialize()).To(HaveOccurred())

			chain := GetBeamDefaultInstance[*DefaultSecurityFilterChain]()
			err := chain.PostConstruct()
			Expect(err).To(HaveOccurred())
			Expect(err.Name()).To(Equal("InvalidSecurityServer"))
		})

		It("fails fast with 1 registered engine", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testWhitespaceServerConfig{})
			Expect(GetContainer().Initialize()).To(HaveOccurred())

			chain := GetBeamDefaultInstance[*DefaultSecurityFilterChain]()
			err := chain.PostConstruct()
			Expect(err).To(HaveOccurred())
			Expect(err.Name()).To(Equal("InvalidSecurityServer"))
		})
	})

	Context("With 1 registered engine (rays.fiber)", func() {
		It("resolves derived FiberServer primary and named servers", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testFiberServersConfig{})
			Expect(GetContainer().Initialize()).NotTo(HaveOccurred())

			chain := GetBeamDefaultInstance[SecurityFilterChain]()
			expectHasHttpSecurity(chain, "rays.fiber.primary", true)
			expectHasHttpSecurity(chain, "rays.fiber.api", true)
			expectHasHttpSecurity(chain, "rays.fiber.other", false)
			expectHasHttpSecurityError(chain, "rays.echo.primary", "InvalidServerName")
			expectHasHttpSecurityError(chain, "rays.fiber.", "InvalidServerName")

			primaryApp := NewMockSecurityAppHandler()
			Expect(chain.Initialize("rays.fiber.primary", primaryApp)).NotTo(HaveOccurred())
			Expect(executePath(primaryApp, "http://www.example.com/fiber-admin/users", "")).To(HaveOccurred())
			Expect(executePath(primaryApp, "http://www.example.com/fiber-admin/users", basicAuthHeader("admin", "admin"))).NotTo(HaveOccurred())

			apiApp := NewMockSecurityAppHandler()
			Expect(chain.Initialize("rays.fiber.api", apiApp)).NotTo(HaveOccurred())
			Expect(executePath(apiApp, "http://www.example.com/fiber-api/data", "")).To(HaveOccurred())
			Expect(executePath(apiApp, "http://www.example.com/fiber-api/data", basicAuthHeader("user", "user"))).NotTo(HaveOccurred())
		})

		It("remaps unannotated HttpSecurity to the sole registered engine's primary server", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testUnannotatedOnlyConfig{})
			Expect(GetContainer().Initialize()).NotTo(HaveOccurred())

			chain := GetBeamDefaultInstance[SecurityFilterChain]()
			expectHasHttpSecurity(chain, "rays.fiber.primary", true)
			expectHasHttpSecurity(chain, "primary", true)

			app := NewMockSecurityAppHandler()
			Expect(chain.Initialize("rays.fiber.primary", app)).NotTo(HaveOccurred())
			Expect(executePath(app, "http://www.example.com/secret/page", "")).To(HaveOccurred())
			Expect(executePath(app, "http://www.example.com/secret/page", basicAuthHeader("admin", "admin"))).NotTo(HaveOccurred())

			legacyApp := NewMockSecurityAppHandler()
			Expect(chain.Initialize("primary", legacyApp)).NotTo(HaveOccurred())
			Expect(executePath(legacyApp, "http://www.example.com/secret/page", "")).To(HaveOccurred())
			Expect(executePath(legacyApp, "http://www.example.com/secret/page", basicAuthHeader("admin", "admin"))).NotTo(HaveOccurred())
		})

		It("merges unannotated and FiberServer-annotated HttpSecurity on primary preserving matcher precedence", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testMixedFiberAndUnannotatedConfig{})
			Expect(GetContainer().Initialize()).NotTo(HaveOccurred())

			chain := GetBeamDefaultInstance[SecurityFilterChain]()
			expectHasHttpSecurity(chain, "rays.fiber.primary", true)

			app := NewMockSecurityAppHandler()
			Expect(chain.Initialize("rays.fiber.primary", app)).NotTo(HaveOccurred())

			// /api/** comes from the FiberServer-annotated matcher chain (requires ADMIN)
			Expect(executePath(app, "http://www.example.com/api/orders", basicAuthHeader("user", "user"))).To(HaveOccurred())
			Expect(executePath(app, "http://www.example.com/api/orders", basicAuthHeader("admin", "admin"))).NotTo(HaveOccurred())

			// /protected/** and /public come from the unannotated catch-all chain
			Expect(executePath(app, "http://www.example.com/protected/home", "")).To(HaveOccurred())
			Expect(executePath(app, "http://www.example.com/protected/home", basicAuthHeader("user", "user"))).NotTo(HaveOccurred())
			Expect(executePath(app, "http://www.example.com/public", "")).NotTo(HaveOccurred())
		})

		It("prioritizes qualified framework policies over legacy bare aliases when matchers overlap", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testOverlappingMatchersConfig{})
			Expect(GetContainer().Initialize()).NotTo(HaveOccurred())

			chain := GetBeamDefaultInstance[SecurityFilterChain]()
			expectHasHttpSecurity(chain, "rays.fiber.api", true)

			app := NewMockSecurityAppHandler()
			Expect(chain.Initialize("rays.fiber.api", app)).NotTo(HaveOccurred())

			// Qualified FiberServer policy (HasRole ADMIN) must win over bare Server policy (PermitAll)
			Expect(executePath(app, "http://www.example.com/shared/resource", "")).To(HaveOccurred())
			Expect(executePath(app, "http://www.example.com/shared/resource", basicAuthHeader("user", "user"))).To(HaveOccurred())
			Expect(executePath(app, "http://www.example.com/shared/resource", basicAuthHeader("admin", "admin"))).NotTo(HaveOccurred())
		})

		It("rejects conflicting matcherless fallback policies when bare api and FiberServer api merge", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testConflictingFallbackApiConfig{})

			Expect(GetContainer().Initialize()).To(HaveOccurred())

			chain := GetBeamDefaultInstance[*DefaultSecurityFilterChain]()
			err := chain.PostConstruct()
			Expect(err).To(HaveOccurred())
			Expect(err.Name()).To(Equal("AmbiguousSecurityServer"))
		})

		It("rejects conflicting matcherless fallback policies when unannotated primary and FiberServer primary merge", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testConflictingFallbackPrimaryConfig{})

			Expect(GetContainer().Initialize()).To(HaveOccurred())

			chain := GetBeamDefaultInstance[*DefaultSecurityFilterChain]()
			err := chain.PostConstruct()
			Expect(err).To(HaveOccurred())
			Expect(err.Name()).To(Equal("AmbiguousSecurityServer"))
		})

		It("warns and merges legacy bare Server names into the sole registered engine", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testBareApiOnlyConfig{})
			Expect(GetContainer().Initialize()).NotTo(HaveOccurred())

			chain := GetBeamDefaultInstance[SecurityFilterChain]()
			expectHasHttpSecurity(chain, "rays.fiber.api", true)

			app := NewMockSecurityAppHandler()
			Expect(chain.Initialize("rays.fiber.api", app)).NotTo(HaveOccurred())
			Expect(executePath(app, "http://www.example.com/legacy-api/status", "")).To(HaveOccurred())
			Expect(executePath(app, "http://www.example.com/legacy-api/status", basicAuthHeader("admin", "admin"))).NotTo(HaveOccurred())
		})

		It("fails fast when an HttpSecurity uses an unknown dotted prefix", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testEchoServersConfig{})

			Expect(GetContainer().Initialize()).To(HaveOccurred())

			chain := GetBeamDefaultInstance[*DefaultSecurityFilterChain]()
			err := chain.PostConstruct()
			Expect(err).To(HaveOccurred())
			Expect(err.Name()).To(Equal("InvalidSecurityServer"))
		})

		It("fails fast when an HttpSecurity has an empty server suffix", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testEmptySuffixConfig{})

			Expect(GetContainer().Initialize()).To(HaveOccurred())

			chain := GetBeamDefaultInstance[*DefaultSecurityFilterChain]()
			err := chain.PostConstruct()
			Expect(err).To(HaveOccurred())
			Expect(err.Name()).To(Equal("InvalidSecurityServer"))
		})

		It("rejects invalid dotted server names in Initialize without mutating app", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testFiberPrimaryOnlyConfig{})
			Expect(GetContainer().Initialize()).NotTo(HaveOccurred())

			chain := GetBeamDefaultInstance[SecurityFilterChain]()
			for _, invalid := range []string{"rays.echo.primary", "rays.fiber.", "rays.fiber. "} {
				app := NewMockSecurityAppHandler()
				err := chain.Initialize(invalid, app)
				Expect(err).To(HaveOccurred())
				Expect(err.Name()).To(Equal("InvalidServerName"))
				Expect(*app.Middlewares).To(BeEmpty())
			}
		})

		It("works with a Service implementing SecurityEngine and injecting Optional[SecurityFilterChain]", func() {
			provider := &testFiberAppProviderService{}
			AddBeamFor(provider)
			AddBeamFor(&testUnannotatedOnlyConfig{})
			Expect(GetContainer().Initialize()).NotTo(HaveOccurred())

			Expect(provider.hasSecurity).To(BeTrue())
			Expect(provider.app).NotTo(BeNil())
			Expect(executePath(provider.app, "http://www.example.com/secret/page", "")).To(HaveOccurred())
			Expect(executePath(provider.app, "http://www.example.com/secret/page", basicAuthHeader("admin", "admin"))).NotTo(HaveOccurred())
		})
	})

	Context("With 2 registered engines (rays.fiber and rays.echo)", func() {
		It("isolates FiberServer and EchoServer chains across primary and named servers", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testSecurityEngine{prefix: "rays.echo"})
			AddBeamFor(&testFiberServersConfig{})
			AddBeamFor(&testEchoServersConfig{})
			Expect(GetContainer().Initialize()).NotTo(HaveOccurred())

			chain := GetBeamDefaultInstance[SecurityFilterChain]()
			expectHasHttpSecurity(chain, "rays.fiber.primary", true)
			expectHasHttpSecurity(chain, "rays.fiber.api", true)
			expectHasHttpSecurity(chain, "rays.echo.primary", true)
			expectHasHttpSecurity(chain, "rays.echo.api", true)
			expectHasHttpSecurityError(chain, "primary", "AmbiguousServerName")
			expectHasHttpSecurityError(chain, "api", "AmbiguousServerName")
			expectHasHttpSecurityError(chain, "rays.gin.primary", "InvalidServerName")

			fiberApp := NewMockSecurityAppHandler()
			Expect(chain.Initialize("rays.fiber.primary", fiberApp)).NotTo(HaveOccurred())
			Expect(executePath(fiberApp, "http://www.example.com/fiber-admin/panel", "")).To(HaveOccurred())
			Expect(executePath(fiberApp, "http://www.example.com/echo-admin/panel", "")).NotTo(HaveOccurred())

			echoApp := NewMockSecurityAppHandler()
			Expect(chain.Initialize("rays.echo.primary", echoApp)).NotTo(HaveOccurred())
			Expect(executePath(echoApp, "http://www.example.com/echo-admin/panel", "")).To(HaveOccurred())
			Expect(executePath(echoApp, "http://www.example.com/fiber-admin/panel", "")).NotTo(HaveOccurred())
		})

		It("allows security configured for only one of the registered engines", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testSecurityEngine{prefix: "rays.echo"})
			AddBeamFor(&testFiberPrimaryOnlyConfig{})
			Expect(GetContainer().Initialize()).NotTo(HaveOccurred())

			chain := GetBeamDefaultInstance[SecurityFilterChain]()
			expectHasHttpSecurity(chain, "rays.fiber.primary", true)
			expectHasHttpSecurity(chain, "rays.echo.primary", false)
		})

		It("initializes cleanly when no HttpSecurity beams are registered", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testSecurityEngine{prefix: "rays.echo"})
			Expect(GetContainer().Initialize()).NotTo(HaveOccurred())

			chain := GetBeamDefaultInstance[SecurityFilterChain]()
			expectHasHttpSecurity(chain, "rays.fiber.primary", false)
			expectHasHttpSecurity(chain, "rays.echo.primary", false)
		})

		It("fails fast when an unannotated HttpSecurity exists", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testSecurityEngine{prefix: "rays.echo"})
			AddBeamFor(&testUnannotatedOnlyConfig{})

			Expect(GetContainer().Initialize()).To(HaveOccurred())

			chain := GetBeamDefaultInstance[*DefaultSecurityFilterChain]()
			err := chain.PostConstruct()
			Expect(err).To(HaveOccurred())
			Expect(err.Name()).To(Equal("AmbiguousSecurityServer"))
		})

		It("fails fast when a bare Server HttpSecurity exists", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testSecurityEngine{prefix: "rays.echo"})
			AddBeamFor(&testBareApiOnlyConfig{})

			Expect(GetContainer().Initialize()).To(HaveOccurred())

			chain := GetBeamDefaultInstance[*DefaultSecurityFilterChain]()
			err := chain.PostConstruct()
			Expect(err).To(HaveOccurred())
			Expect(err.Name()).To(Equal("AmbiguousSecurityServer"))
		})

		It("fails fast when an HttpSecurity uses an unknown dotted prefix", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testSecurityEngine{prefix: "rays.echo"})
			AddBeamFor(&testUnknownPrefixConfig{})

			Expect(GetContainer().Initialize()).To(HaveOccurred())

			chain := GetBeamDefaultInstance[*DefaultSecurityFilterChain]()
			err := chain.PostConstruct()
			Expect(err).To(HaveOccurred())
			Expect(err.Name()).To(Equal("InvalidSecurityServer"))
		})

		It("rejects ambiguous and invalid server names in Initialize without mutating app", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testSecurityEngine{prefix: "rays.echo"})
			AddBeamFor(&testFiberPrimaryOnlyConfig{})
			Expect(GetContainer().Initialize()).NotTo(HaveOccurred())

			chain := GetBeamDefaultInstance[SecurityFilterChain]()

			for _, ambiguous := range []string{"primary", "api"} {
				app := NewMockSecurityAppHandler()
				err := chain.Initialize(ambiguous, app)
				Expect(err).To(HaveOccurred())
				Expect(err.Name()).To(Equal("AmbiguousServerName"))
				Expect(*app.Middlewares).To(BeEmpty())
			}

			for _, invalid := range []string{"rays.gin.primary", "rays.fiber.", "rays.echo. "} {
				app := NewMockSecurityAppHandler()
				err := chain.Initialize(invalid, app)
				Expect(err).To(HaveOccurred())
				Expect(err.Name()).To(Equal("InvalidServerName"))
				Expect(*app.Middlewares).To(BeEmpty())
			}
		})
	})

	Context("Engine prefix validation", func() {
		DescribeTable("rejects invalid prefixes",
			func(prefix string) {
				AddBeamFor(&testSecurityEngine{prefix: prefix})
				Expect(GetContainer().Initialize()).To(HaveOccurred())

				chain := GetBeamDefaultInstance[*DefaultSecurityFilterChain]()
				err := chain.PostConstruct()
				Expect(err).To(HaveOccurred())
				Expect(err.Name()).To(Equal("InvalidSecurityEnginePrefix"))
			},
			Entry("empty prefix", ""),
			Entry("whitespace prefix", "rays fiber"),
			Entry("leading dot", ".rays.fiber"),
			Entry("trailing dot", "rays.fiber."),
			Entry("empty segment", "rays..fiber"),
		)

		It("rejects duplicate engine prefixes", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})

			Expect(GetContainer().Initialize()).To(HaveOccurred())

			chain := GetBeamDefaultInstance[*DefaultSecurityFilterChain]()
			err := chain.PostConstruct()
			Expect(err).To(HaveOccurred())
			Expect(err.Name()).To(Equal("DuplicateSecurityEngine"))
		})

		It("rejects shadowing engine prefixes", func() {
			AddBeamFor(&testSecurityEngine{prefix: "rays"})
			AddBeamFor(&testSecurityEngine{prefix: "rays.fiber"})

			Expect(GetContainer().Initialize()).To(HaveOccurred())

			chain := GetBeamDefaultInstance[*DefaultSecurityFilterChain]()
			err := chain.PostConstruct()
			Expect(err).To(HaveOccurred())
			Expect(err.Name()).To(Equal("AmbiguousSecurityEnginePrefix"))
		})
	})
})
