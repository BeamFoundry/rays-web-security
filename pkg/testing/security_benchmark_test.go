package testing_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	. "github.com/BeamFoundry/rays/pkg/core"
	. "github.com/BeamFoundry/rays/pkg/testing"
	. "github.com/BeamFoundry/rays/pkg/web"

	_ "github.com/BeamFoundry/rays-web-security/internal/autoconfig"

	. "github.com/BeamFoundry/rays-web-security/pkg/auth"
	. "github.com/BeamFoundry/rays-web-security/pkg/config"
	. "github.com/BeamFoundry/rays-web-security/pkg/core"
	. "github.com/BeamFoundry/rays-web-security/pkg/password"
	. "github.com/BeamFoundry/rays-web-security/pkg/testing"

	. "github.com/onsi/gomega"
)

type benchUserDetailsConfig struct {
	Configuration
}

func (c *benchUserDetailsConfig) PasswordEncoder() PasswordEncoder {
	return NoOpPasswordEncoder{}.New()
}

func (c *benchUserDetailsConfig) UserDetailsService(
	that struct {
		encoder PasswordEncoder `@:"Inject"`
	},
) UserDetailsService {
	mgr := InMemoryUserDetailsManager{}.New(that.encoder)
	mgr.NewUser().
		WithUsername("admin").
		WithPassword("admin").
		WithAuthorities([]GrantedAuthority{Authority("ROLE_USER"), Authority("ROLE_ADMIN")}).
		Build()
	return mgr
}

type benchMultiChainConfig struct {
	Configuration
}

func (c *benchMultiChainConfig) StaticChain() *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		Match("/assets/**", "/static/**").
		Csrf().Disable().
		SessionCreationPolicy().Stateless().
		AnyRequest().PermitAll().
		Build()
}

func (c *benchMultiChainConfig) ApiChain() *HttpSecurity {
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

func (c *benchMultiChainConfig) PreAuthChain() *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		Match("/internal/**").
		Csrf().Disable().
		SessionCreationPolicy().Stateless().
		AuthorizedHTTPRequests().
		Paths("/internal/admin/**").HasRole("ADMIN").
		And().
		AnyRequest().Authenticated().
		PreAuth().
		PrincipalHeader("X-Remote-User").
		And().
		Build()
}

func (c *benchMultiChainConfig) WebChain() *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AuthorizedHTTPRequests().
		Paths("/public/**").PermitAll().
		Paths("/admin/**").HasRole("ADMIN").
		And().
		AnyRequest().PermitAll().
		FormLogin().And().
		Build()
}

type benchResponse struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

func benchJSONRoute(handler SecurityHandler) error {
	payload, err := json.Marshal(benchResponse{
		Status:  "ok",
		Message: "hello from rays-web-security",
	})
	if err != nil {
		return fmt.Errorf("marshal bench response: %w", err)
	}
	handler.SetHeader("Content-Type", "application/json")
	if _, err = handler.Write(payload); err != nil {
		return fmt.Errorf("write bench response: %w", err)
	}
	return nil
}

func setupBenchSecurityApp(b *testing.B, routes ...string) (*MockSecurityAppHandler, UserDetails) {
	b.Helper()
	RegisterTestingT(b)

	GetContainer().Reset()
	if err := GetContainer().LoadConfigAt(map[string]any{"level": "ERROR"}, "rays.logging"); err != nil {
		b.Fatalf("failed to configure logging: %v", err)
	}
	if _, err := GetContainer().AddBeamFor(&benchUserDetailsConfig{}); err != nil {
		b.Fatalf("failed to add user details config: %v", err)
	}
	if _, err := GetContainer().AddBeamFor(&benchMultiChainConfig{}); err != nil {
		b.Fatalf("failed to add multi-chain config: %v", err)
	}
	GetContainer().EnableScanning()
	if err := GetContainer().Initialize(); err != nil {
		b.Fatalf("failed to initialize container: %v", err)
	}

	chain := GetBeamDefaultInstance[SecurityFilterChain]()
	app := NewMockSecurityAppHandler()
	if err := chain.Initialize("primary", app); err != nil {
		b.Fatalf("failed to initialize security filter chain: %v", err)
	}
	for _, path := range routes {
		app.Get(path, benchJSONRoute)
	}

	uds := GetBeamDefaultInstance[UserDetailsService]()
	admin := uds.LoadUserByUsername("admin")
	return app, admin
}

func mustParseBenchURL(b *testing.B, raw string) *url.URL {
	b.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		b.Fatalf("failed to parse URL %q: %v", raw, err)
	}
	return u
}

func runBenchLoop(b *testing.B, app *MockSecurityAppHandler, handler *MockSecurityHandler) {
	b.Helper()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		handler.Res.Body.Reset()
		if err := app.Execute(handler); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSecurityFilterChain(b *testing.B) {
	b.Run("WithoutSecurity", func(b *testing.B) {
		app := NewMockSecurityAppHandler()
		app.Get("/public/health", benchJSONRoute)
		handler := NewMockSecurityHandler(HttpMethods.GET, mustParseBenchURL(b, "http://www.example.com/public/health"))
		runBenchLoop(b, app, handler)
	})

	b.Run("WithSecurity/PermitAll_CatchAll", func(b *testing.B) {
		app, _ := setupBenchSecurityApp(b, "/public/health")
		handler := NewMockSecurityHandler(HttpMethods.GET, mustParseBenchURL(b, "http://www.example.com/public/health"))
		runBenchLoop(b, app, handler)
	})

	b.Run("WithSecurity/PermitAll_PathMatched", func(b *testing.B) {
		app, _ := setupBenchSecurityApp(b, "/assets/app.js")
		handler := NewMockSecurityHandler(HttpMethods.GET, mustParseBenchURL(b, "http://www.example.com/assets/app.js"))
		runBenchLoop(b, app, handler)
	})

	b.Run("WithSecurity/SessionAuthenticated", func(b *testing.B) {
		app, admin := setupBenchSecurityApp(b, "/admin/dashboard")
		handler := NewMockSecurityHandler(HttpMethods.GET, mustParseBenchURL(b, "http://www.example.com/admin/dashboard"))
		handler.SetCookie(&http.Cookie{
			Name:     "session_id",
			Value:    "bench-session",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
		auth := UsernamePasswordAuthenticationToken{}.NewAuthenticated(admin, "", admin.GetAuthorities())
		handler.SetSessionValue("authentication", auth)
		runBenchLoop(b, app, handler)
	})

	b.Run("WithSecurity/BasicAuth_Stateless_NoOp", func(b *testing.B) {
		app, _ := setupBenchSecurityApp(b, "/api/admin/users")
		handler := NewMockSecurityHandler(HttpMethods.GET, mustParseBenchURL(b, "http://www.example.com/api/admin/users"))
		handler.SetHeader("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:admin")))
		runBenchLoop(b, app, handler)
	})

	b.Run("WithSecurity/PreAuth_Stateless", func(b *testing.B) {
		app, _ := setupBenchSecurityApp(b, "/internal/admin/metrics")
		handler := NewMockSecurityHandler(HttpMethods.GET, mustParseBenchURL(b, "http://www.example.com/internal/admin/metrics"))
		handler.SetHeader("X-Remote-User", "admin")
		runBenchLoop(b, app, handler)
	})
}
