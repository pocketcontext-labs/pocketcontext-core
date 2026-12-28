// Package mirror provides shared, product-agnostic primitives and contract
// checks for passive-capture mirror applications and supervised guests.
//
// Nothing in this package carries a product identity, default header name,
// collection name, or route table: every caller supplies its own parameters.
package mirror

import (
	"errors"
	"net/http"
	"strings"
)

// RouteRule identifies one exact HTTP method and path pair allowed through
// an ExtensionOriginPolicy.
type RouteRule struct {
	Method string
	Path   string
}

// ExtensionOriginPolicy rewrites browser-extension background requests
// (Origin: chrome-extension://...) for explicitly allowlisted ingest routes
// while stripping Origin, Cookie, and Authorization so only the caller's
// write-only ingest token can authenticate the forwarded request.
type ExtensionOriginPolicy struct {
	TokenHeader string
	Routes      []RouteRule
}

// Validate checks that the policy has a non-empty token header and at least one
// well-formed route rule.
func (p ExtensionOriginPolicy) Validate() error {
	if strings.TrimSpace(p.TokenHeader) == "" {
		return errors.New("mirror: ExtensionOriginPolicy.TokenHeader is required")
	}
	if len(p.Routes) == 0 {
		return errors.New("mirror: ExtensionOriginPolicy.Routes must not be empty")
	}
	for _, r := range p.Routes {
		if strings.TrimSpace(r.Method) == "" || !strings.HasPrefix(r.Path, "/") {
			return errors.New("mirror: ExtensionOriginPolicy route requires HTTP method and leading '/' path")
		}
	}
	return nil
}

// Allows reports whether method and path are in the policy's route allowlist.
func (p ExtensionOriginPolicy) Allows(method, path string) bool {
	for _, r := range p.Routes {
		if strings.EqualFold(r.Method, method) && r.Path == path {
			return true
		}
	}
	return false
}

// Rewrite strips Origin, Cookie, and Authorization on out when in targets an
// allowlisted route with a chrome-extension:// Origin and a non-empty token
// header. All other requests are left untouched so the backend's normal Origin
// and authentication guards apply. Returns true when headers were rewritten.
func (p ExtensionOriginPolicy) Rewrite(in, out *http.Request) bool {
	if in == nil || out == nil || in.URL == nil {
		return false
	}
	if strings.TrimSpace(p.TokenHeader) == "" {
		return false
	}
	if !p.Allows(in.Method, in.URL.Path) {
		return false
	}
	if strings.TrimSpace(in.Header.Get(p.TokenHeader)) == "" {
		return false
	}
	origin := strings.TrimSpace(in.Header.Get("Origin"))
	if !strings.HasPrefix(strings.ToLower(origin), "chrome-extension://") {
		return false
	}
	out.Header.Del("Origin")
	out.Header.Del("Cookie")
	out.Header.Del("Authorization")
	return true
}
