package manager

import (
	. "github.com/BeamFoundry/rays/pkg/core"

	. "github.com/BeamFoundry/rays-web-security/pkg/auth"
	. "github.com/BeamFoundry/rays-web-security/pkg/core"
)

type UserDetailsAuthenticationProvider struct {
	service UserDetailsService
	encoder PasswordEncoder
	// logger  logging.Logging `@:"Inject"`
}

var _ AuthenticationProvider = &UserDetailsAuthenticationProvider{}

func (this UserDetailsAuthenticationProvider) New(service UserDetailsService) *UserDetailsAuthenticationProvider {
	this.service = service
	return &this
}

func (this *UserDetailsAuthenticationProvider) SetEncoder(encoder PasswordEncoder) {
	this.encoder = encoder
}

func (this *UserDetailsAuthenticationProvider) Supports(authentication Authentication) bool {
	_, ok := authentication.(*UsernamePasswordAuthenticationToken)
	return ok
}

func (this *UserDetailsAuthenticationProvider) Authenticate(authentication Authentication) (Authentication, AuthenticationException) {
	token := authentication.(*UsernamePasswordAuthenticationToken)

	if this.service == nil {
		return nil, InternalAuthenticationException{}.New("UserDetailsService is not available", authentication)
	}

	user := this.service.LoadUserByUsername(token.GetPrincipal().(string))
	if user == nil {
		return nil, BadCredentialsException{}.New("UserDetailAuthenticationProvider: Bad credentials", authentication)
	}

	switch {
	case user.IsExpired():
		return authentication, AccountExpiredException{}.New("UserDetailsService: User is expired", authentication)
	case user.IsCredentialExpired():
		return authentication, CredentialsExpiredException{}.New("UserDetailsService: User credentials have expired", authentication)
	case user.IsLocked():
		return authentication, LockedException{}.New("UserDetailsService: User is locked", authentication)
	case user.IsDisabled():
		return authentication, DisabledException{}.New("UserDetailsService: User is disabled", authentication)
	case !this.encoder.Matches([]byte(token.GetCredentials().(string)), []byte(user.GetPassword())):
		return authentication, BadCredentialsException{}.New("UserDetailAuthenticationProvider: Bad credentials", authentication)
	}

	authentication = UsernamePasswordAuthenticationToken{}.NewAuthenticated(user, "", user.GetAuthorities())
	token.EraseCredentials()
	return authentication, nil
}

type AnonymousAuthenticationProvider struct {
	Component
}

var _ AuthenticationProvider = &AnonymousAuthenticationProvider{}

var _, _ = any(&AnonymousAuthenticationProvider{}).(Stereotype)

func (this *AnonymousAuthenticationProvider) Supports(authentication Authentication) bool {
	_, ok := authentication.(*AnonymousAuthenticationToken)
	return ok
}

func (this *AnonymousAuthenticationProvider) Authenticate(authentication Authentication) (Authentication, AuthenticationException) {
	return authentication, nil
}

type RememberMeAuthenticationProvider struct {
	Component
}

var _ AuthenticationProvider = &RememberMeAuthenticationProvider{}

var _, _ = any(&RememberMeAuthenticationProvider{}).(Stereotype)

func (this *RememberMeAuthenticationProvider) Supports(authentication Authentication) bool {
	_, ok := authentication.(*RememberMeAuthenticationToken)
	return ok
}

func (this *RememberMeAuthenticationProvider) Authenticate(authentication Authentication) (Authentication, AuthenticationException) {
	return authentication, nil
}
