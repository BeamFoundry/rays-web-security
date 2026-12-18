package config

import (
	"fmt"

	. "github.com/BeamFoundry/rays/pkg/lang"
	. "github.com/BeamFoundry/rays/pkg/util"
	. "github.com/BeamFoundry/rays/pkg/web"
)

// HttpMatcherEnum is an Enum type to match path request.
type HttpMatcherEnum struct {
	PATHS,
	METHOD,
	METHOD_AND_PATHS Enum[HttpMatcherEnum]
}

var httpMatchers = Enum[HttpMatcherEnum]{}.New()

// HttpMatcher provides additional function around a [HttpMatcherEnum]
type HttpMatcher struct {
	methodStr string
	str       string
	paths     []*AntMatcher
	matcher   Enum[HttpMatcherEnum]
	method    HttpMethod
}

func newHttpMatcher(matcher Enum[HttpMatcherEnum], method HttpMethod, paths []*AntMatcher) *HttpMatcher {
	m := &HttpMatcher{
		paths:   paths,
		matcher: matcher,
		method:  method,
	}
	switch matcher {
	case httpMatchers.METHOD:
		m.methodStr = method.String()
		m.str = fmt.Sprintf("%s[%s]", matcher, m.methodStr)
	case httpMatchers.METHOD_AND_PATHS:
		m.methodStr = method.String()
		m.str = fmt.Sprintf("%s%s", m.methodStr, paths)
	default:
		m.str = fmt.Sprintf("%s%s", matcher, paths)
	}
	return m
}

// Match will return true if this HttpMatcher match the provided method and path.
func (this *HttpMatcher) Match(method, path string) bool {
	switch this.matcher {
	case httpMatchers.METHOD:
		if method == this.methodStr {
			return true
		}
	case httpMatchers.METHOD_AND_PATHS:
		if method != this.methodStr {
			return false
		}
	default:
	}
	for _, matcher := range this.paths {
		if matcher.MatchString(path) {
			return true
		}
	}
	return false
}

// String() returns a visual representation of this HttpMatcher rule.
func (this *HttpMatcher) String() string {
	return this.str
}
