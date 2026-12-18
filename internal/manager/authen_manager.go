package manager

import (
	"context"
	"fmt"
	"reflect"

	. "github.com/BeamFoundry/rays/pkg/core"

	. "github.com/BeamFoundry/rays-web-security/pkg/auth"
	. "github.com/BeamFoundry/rays-web-security/pkg/core"
)

type AuthenticationProviderManager struct {
	Service
	Manager
	logger    Logging                  `@:"Inject"`
	providers []AuthenticationProvider `@:"Inject"`
}

var _ AuthenticationManager = &AuthenticationProviderManager{}

var _, _ = any(&AuthenticationProviderManager{}).(Stereotype)

func (this *AuthenticationProviderManager) Authenticate(authentication Authentication) (Authentication, AuthenticationException) {
	traceEnabled := this.logger.Handler().Enabled(context.Background(), LevelTrace)
	debugEnabled := this.logger.Handler().Enabled(context.Background(), LevelDebug)
	for _, p := range this.providers {
		if !p.Supports(authentication) {
			if traceEnabled {
				this.logger.Trace("AuthenticationProviderManager : Unsupported provider for authentication type", "provider", reflect.TypeOf(p), "authentication", reflect.TypeOf(authentication))
			}
			continue
		}
		if debugEnabled {
			this.logger.Debug("Supported provider", "type", reflect.TypeOf(p))
		}
		auth, ex := this.authenticateWithProvider(p, authentication)
		if ex != nil {
			return authentication, ex
		}
		if traceEnabled {
			this.logger.Trace("Successful", "Authentication", auth)
		}
		return auth, nil
	}
	return authentication, ProviderNotFoundException{}.New("Not able to find an AuthenticationProvider to validate this Authentication", authentication)
}

func (this *AuthenticationProviderManager) authenticateWithProvider(p AuthenticationProvider, authentication Authentication) (auth Authentication, authEx AuthenticationException) {
	defer func() {
		if r := recover(); r != nil {
			authEx = InternalAuthenticationException{}.New(fmt.Sprintf("An unknown authentication error occurred: %v", r), authentication)
		}
	}()

	auth, authEx = p.Authenticate(authentication)
	if authEx != nil {
		if _, ok := authEx.(AccountStatusException); ok {
			this.logger.Error("AccountStatusException", "message", authEx.Error())
		} else {
			this.logger.Error("AuthenticationException", "message", authEx.Error())
		}
	}
	return auth, authEx
}
