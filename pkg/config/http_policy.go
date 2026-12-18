package config

import (
	"fmt"
	"slices"

	. "github.com/BeamFoundry/rays/pkg/lang"

	. "github.com/BeamFoundry/rays-web-security/pkg/auth"
	. "github.com/BeamFoundry/rays-web-security/pkg/core"
)

type HttpPolicyEnum struct {
	PERMIT_ALL,
	DENY_ALL,
	HAS_AUTHORITY,
	HAS_ANY_AUTHORITY,
	ANONYMOUS,
	AUTHENTICATED Enum[HttpPolicyEnum]
}

var httpPolicies = Enum[HttpPolicyEnum]{}.New()

type HttpPolicy struct {
	str         string
	debugValue  string
	authorities []string
	policy      Enum[HttpPolicyEnum]
}

func (this HttpPolicy) newPolicy(policy Enum[HttpPolicyEnum], authorities []string) *HttpPolicy {
	this.policy = policy
	this.authorities = slices.Clone(authorities)
	switch policy {
	case httpPolicies.HAS_AUTHORITY, httpPolicies.HAS_ANY_AUTHORITY:
		this.str = fmt.Sprintf("%s%s", policy, this.authorities)
	default:
		this.str = policy.String()
	}
	this.debugValue = "POLICY:" + this.str
	return &this
}

func (this *HttpPolicy) Allow(authentication Authentication) bool {
	switch this.policy {
	case httpPolicies.PERMIT_ALL:
		return true
	case httpPolicies.DENY_ALL:
		return false
	case httpPolicies.HAS_AUTHORITY, httpPolicies.HAS_ANY_AUTHORITY:
		for _, authority := range authentication.GetAuthorities() {
			if slices.Contains(this.authorities, authority.Authority()) {
				return true
			}
		}
	case httpPolicies.ANONYMOUS:
		_, ok := authentication.(*AnonymousAuthenticationToken)
		return ok
	case httpPolicies.AUTHENTICATED:
		return authentication.IsAuthenticated()
	default:
	}
	return false
}

func (this *HttpPolicy) String() string {
	return this.str
}

// DebugValue() returns the precomputed debug string for this policy.
func (this *HttpPolicy) DebugValue() string {
	return this.debugValue
}

// HttpPolicyConfigurer is a generic type used to set the HttpPolicy on another object of type S.
type HttpPolicyConfigurer[S any] struct {
	next   S
	setter func(*HttpPolicy)
}

func (this HttpPolicyConfigurer[S]) newConfigurer(next S, setter func(*HttpPolicy)) *HttpPolicyConfigurer[S] {
	this.next = next
	this.setter = setter
	return &this
}

// PermitAll() configure the HttpPolicy to permit all access.
func (this *HttpPolicyConfigurer[S]) PermitAll() S {
	this.setter(HttpPolicy{}.newPolicy(httpPolicies.PERMIT_ALL, []string{}))
	return this.next
}

// DenyAll() configure the HttpPolicy to deny all access.
func (this *HttpPolicyConfigurer[S]) DenyAll() S {
	this.setter(HttpPolicy{}.newPolicy(httpPolicies.DENY_ALL, []string{}))
	return this.next
}

// HasAuthority() configure the HttpPolicy to permit access only to te provided authority.
//
// An authority is for example "ROLE_USER".
func (this *HttpPolicyConfigurer[S]) HasAuthority(authority string) S {
	this.setter(HttpPolicy{}.newPolicy(httpPolicies.HAS_AUTHORITY, []string{authority}))
	return this.next
}

// HasRole() configure the HttpPolicy to permit access only to the provided role.
//
// WARNING: A role is for example "USER". Internally it will be converted to an authority of "ROLE_USER".
func (this *HttpPolicyConfigurer[S]) HasRole(role string) S {
	this.setter(HttpPolicy{}.newPolicy(httpPolicies.HAS_AUTHORITY, []string{"ROLE_" + role}))
	return this.next
}

// HasAnyAuthority() configure the HttpPolicy to permit access only to the provided authorities.
//
// NOTE: An authority is for example "ROLE_USER".
func (this *HttpPolicyConfigurer[S]) HasAnyAuthority(authorities []string) S {
	this.setter(HttpPolicy{}.newPolicy(httpPolicies.HAS_ANY_AUTHORITY, authorities))
	return this.next
}

// HasAnyRole() configure the HttpPolicy to permit access only to the provided roles.
//
// WARNING: A role is for example "USER". Internally it will be converted to an authority of "ROLE_USER".
func (this *HttpPolicyConfigurer[S]) HasAnyRole(roles []string) S {
	var authorities []string
	for _, role := range roles {
		authorities = append(authorities, "ROLE_"+role)
	}
	this.setter(HttpPolicy{}.newPolicy(httpPolicies.HAS_ANY_AUTHORITY, authorities))
	return this.next
}

// Anonymous() configure the HttpPolicy to permit access only to anonymous users.
func (this *HttpPolicyConfigurer[S]) Anonymous() S {
	this.setter(HttpPolicy{}.newPolicy(httpPolicies.ANONYMOUS, []string{}))
	return this.next
}

// Authenticated() configure the HttpPolicy to permit access only to authenticated users.
func (this *HttpPolicyConfigurer[S]) Authenticated() S {
	this.setter(HttpPolicy{}.newPolicy(httpPolicies.AUTHENTICATED, []string{}))
	return this.next
}
