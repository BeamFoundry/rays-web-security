package core_test

import (
	. "github.com/BeamFoundry/rays/pkg/core"
	. "github.com/BeamFoundry/rays/pkg/testing"

	. "github.com/BeamFoundry/rays-web-security/pkg/config"
	. "github.com/BeamFoundry/rays-web-security/pkg/core"
	. "github.com/BeamFoundry/rays-web-security/pkg/testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

type SecurityEngineConfiguration struct {
	Configuration
}

func (this *SecurityEngineConfiguration) SecurityEngine() SecurityEngine {
	return DefaultSecurityEngine{}.New("rays.fiber")
}

func (this *SecurityEngineConfiguration) HttpSecurity() *HttpSecurity {
	return (&HttpSecurityBuilder{}).
		AnyRequest().Authenticated().
		Basic().
		Build()
}

var _ = Describe("DefaultSecurityEngine", func() {
	It("returns the configured prefix from ServerPrefix", func() {
		engine := DefaultSecurityEngine{}.New("rays.fiber")
		Expect(engine).NotTo(BeNil())
		Expect(engine.ServerPrefix()).To(Equal("rays.fiber"))

		var iface SecurityEngine = engine
		Expect(iface.ServerPrefix()).To(Equal("rays.fiber"))
	})

	It("integrates with SecurityFilterChain when provided by a Configuration", func() {
		GetContainer().EnableScanning()
		AddBeamFor(&SecurityEngineConfiguration{})
		Expect(GetContainer().Initialize()).NotTo(HaveOccurred())

		chain := GetBeamDefaultInstance[SecurityFilterChain]()
		Expect(chain).NotTo(BeNil())

		hasFiber, err := chain.HasHttpSecurity("rays.fiber.primary")
		Expect(err).NotTo(HaveOccurred())
		Expect(hasFiber).To(BeTrue())

		hasEcho, err := chain.HasHttpSecurity("rays.echo.primary")
		Expect(hasEcho).To(BeFalse())
		Expect(err).To(HaveOccurred())
		Expect(err.Name()).To(Equal("InvalidServerName"))

		app := NewMockSecurityAppHandler()
		Expect(chain.Initialize("rays.fiber.primary", app)).NotTo(HaveOccurred())
	})
})
