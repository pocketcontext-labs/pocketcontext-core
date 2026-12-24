package appserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/time/rate"
)

// ValidateHTTPSDomain accepts one explicit ASCII DNS name, never a wildcard,
// URL or address. IDNs can be supplied in their ASCII (punycode) form.
func ValidateHTTPSDomain(domain string) error {
	if len(domain) > 253 || !strings.Contains(domain, ".") || net.ParseIP(domain) != nil || domain != strings.ToLower(domain) {
		return errors.New("domain must be a lowercase DNS name, without a scheme, port, path or wildcard")
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("domain contains an invalid DNS label")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return errors.New("domain must use ASCII DNS labels; use punycode for international names")
			}
		}
	}
	return nil
}

const maxAdditionalDomains = 16

// validateAdditionalDomains checks optional extra hosted domains: each must be
// a valid lowercase ASCII DNS name distinct from primary and without duplicates.
func validateAdditionalDomains(primary string, extras []string) ([]string, error) {
	additional, _, err := validateHostedDomains(primary, extras, nil)
	return additional, err
}

// validateHostedDomains checks optional full-app and public-only hosted domains:
// each must be a valid lowercase ASCII DNS name, distinct from primary and from
// every other configured domain, within maxAdditionalDomains in total.
func validateHostedDomains(primary string, additional, publicOnly []string) ([]string, []string, error) {
	if len(additional) == 0 && len(publicOnly) == 0 {
		return nil, nil, nil
	}
	if len(additional)+len(publicOnly) > maxAdditionalDomains {
		return nil, nil, fmt.Errorf("at most %d additional domains are allowed", maxAdditionalDomains)
	}
	seen := map[string]bool{primary: true}
	var outAdditional []string
	if len(additional) > 0 {
		outAdditional = make([]string, 0, len(additional))
		for _, d := range additional {
			if err := ValidateHTTPSDomain(d); err != nil {
				return nil, nil, fmt.Errorf("additional domain %q: %w", d, err)
			}
			if seen[d] {
				return nil, nil, fmt.Errorf("duplicate or primary additional domain %q", d)
			}
			seen[d] = true
			outAdditional = append(outAdditional, d)
		}
	}
	var outPublicOnly []string
	if len(publicOnly) > 0 {
		outPublicOnly = make([]string, 0, len(publicOnly))
		for _, d := range publicOnly {
			if err := ValidateHTTPSDomain(d); err != nil {
				return nil, nil, fmt.Errorf("public-only domain %q: %w", d, err)
			}
			if seen[d] {
				return nil, nil, fmt.Errorf("duplicate or conflicting public-only domain %q", d)
			}
			seen[d] = true
			outPublicOnly = append(outPublicOnly, d)
		}
	}
	return outAdditional, outPublicOnly, nil
}

func matchPublicDomain(host, primary string, additional []string) (string, bool) {
	candidate := strings.TrimSuffix(host, ":443")
	if candidate == primary {
		return primary, true
	}
	for _, extra := range additional {
		if candidate == extra {
			return extra, true
		}
	}
	return "", false
}

func matchHostedPublicDomain(host, primary string, additional, publicOnly []string) (string, bool, bool) {
	if matched, ok := matchPublicDomain(host, primary, additional); ok {
		return matched, false, true
	}
	candidate := strings.TrimSuffix(host, ":443")
	for _, pub := range publicOnly {
		if candidate == pub {
			return pub, true, true
		}
	}
	return "", false, false
}

// isPublicOnlyBlockedPath reports whether path belongs to core's MCP, OAuth,
// bundle, maintenance, or hosted sign-in surfaces that must never be exposed on
// public-only custom domains.
func isPublicOnlyBlockedPath(p, identityLoginPath string) bool {
	if p == "/mcp" || strings.HasPrefix(p, "/mcp/") ||
		p == "/oauth" || strings.HasPrefix(p, "/oauth/") ||
		strings.HasPrefix(p, "/.well-known/oauth-") ||
		p == "/bundle" || strings.HasPrefix(p, "/bundle/") ||
		p == "/api/bundle" || strings.HasPrefix(p, "/api/bundle/") ||
		p == "/api/context/maintenance" || strings.HasPrefix(p, "/api/context/maintenance/") ||
		p == "/api/collections/users" || strings.HasPrefix(p, "/api/collections/users/") {
		return true
	}
	if identityLoginPath != "" && (p == identityLoginPath || strings.HasPrefix(p, identityLoginPath+"/")) {
		return true
	}
	return false
}

type publicContextKey struct{}
type publicOriginContextKey struct{}

// IsPublicRequest reports whether a request came through the public listener.
func IsPublicRequest(r *http.Request) bool { return publicRequest(r) }

// PublicOrigin returns the configured public origin set by the public handler.
// It cannot be supplied by a client or forwarded header.
func PublicOrigin(r *http.Request) (string, bool) {
	origin, _ := r.Context().Value(publicOriginContextKey{}).(string)
	return origin, origin != ""
}

func publicRequest(r *http.Request) bool {
	v, _ := r.Context().Value(publicContextKey{}).(bool)
	return v
}

// The AccountsMulti instance-wide sign-in ceilings: 100 at once, refilled one
// per 100 ms (600 a minute), in front of which each client has its own budget.
const (
	hostedMultiEmailEvery = 100 * time.Millisecond
	hostedMultiEmailBurst = 100
)

type authAttempt struct {
	limiter *rate.Limiter
	touched time.Time
}
type publicAuthLimiter struct {
	mu      sync.Mutex
	entries map[string]authAttempt
}

func (l *publicAuthLimiter) allow(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries == nil {
		l.entries = make(map[string]authAttempt)
	}
	entry, ok := l.entries[host]
	if !ok {
		if len(l.entries) >= 4096 {
			for k, v := range l.entries {
				if now.Sub(v.touched) > 10*time.Minute {
					delete(l.entries, k)
				}
			}
			if len(l.entries) >= 4096 {
				return false
			}
		}
		entry.limiter = rate.NewLimiter(rate.Every(6*time.Second), 10)
	}
	entry.touched = now
	l.entries[host] = entry
	return entry.limiter.Allow()
}

func publicHandler(rt *Runtime, app core.App, domain string, next http.Handler, oauth ...*mcpOAuth) http.Handler {
	return publicHandlerMode(rt, app, domain, next, false, oauth...)
}

func publicHandlerMode(rt *Runtime, app core.App, domain string, next http.Handler, hosted bool, oauth ...*mcpOAuth) http.Handler {
	return publicHandlerModeWithUIDev(rt, app, domain, next, hosted, false, oauth...)
}

func publicHandlerModeWithUIDev(rt *Runtime, app core.App, domain string, next http.Handler, hosted, uiDev bool, oauth ...*mcpOAuth) http.Handler {
	var mcp *mcpOAuth
	if len(oauth) > 0 {
		mcp = oauth[0]
	}
	return newPublicHandler(rt, app, domain, next, publicHandlerOptions{hosted: hosted, uiDev: uiDev}, mcp)
}

// publicHandlerOptions selects the public handler's mode. proxy is set only by
// hosted plain HTTP serving; native HTTPS never trusts a forwarded header.
// limiter, when set, is the per-address sign-in limiter (tests inspect it).
type publicHandlerOptions struct {
	hosted, uiDev     bool
	proxy             *HostedProxy
	limiter           *publicAuthLimiter
	identityLoginPath string
	additionalDomains []string
	publicOnlyDomains []string
}

func newPublicHandler(rt *Runtime, app core.App, domain string, next http.Handler, opts publicHandlerOptions, mcp *mcpOAuth) http.Handler {
	hosted, uiDev, proxy := opts.hosted, opts.uiDev, opts.proxy
	if !hosted {
		proxy = nil
	}
	route := rt.cfg.Policy.PublicRoute(app)
	keyHeader := rt.cfg.Identity.LocalKeyHeader
	bodyLimit := rt.cfg.Policy.PublicBodyLimit
	limiter := opts.limiter
	if limiter == nil {
		limiter = &publicAuthLimiter{}
	}
	emailLimiter := rate.NewLimiter(rate.Every(6*time.Second), 10)
	redemptionLimiter := rate.NewLimiter(rate.Every(6*time.Second), 10)
	globalInfo := rateLimitInfo{"", 6, 10, 0, 60}
	// With AccountsMulti one client must not spend every account's sign-in
	// emails: each client address has the budget the instance had before
	// (10, refilled one per 6 s), and the instance a larger ceiling.
	var emailClients, redemptionClients *publicAuthLimiter
	if hosted && rt.cfg.Policy.Accounts == AccountsMulti {
		emailLimiter = rate.NewLimiter(rate.Every(hostedMultiEmailEvery), hostedMultiEmailBurst)
		redemptionLimiter = rate.NewLimiter(rate.Every(hostedMultiEmailEvery), hostedMultiEmailBurst)
		globalInfo = rateLimitInfo{"", 1, hostedMultiEmailBurst, 0, int(hostedMultiEmailEvery * hostedMultiEmailBurst / time.Second)}
		emailClients, redemptionClients = &publicAuthLimiter{}, &publicAuthLimiter{}
	}
	var otpMu sync.Mutex // Serialize OTP redemption, including validation and deletion.

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hosted && r.URL.Path == "/up" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			return
		}
		matchedDomain, publicOnly, ok := matchHostedPublicDomain(r.Host, domain, opts.additionalDomains, opts.publicOnlyDomains)
		if !ok {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "Unexpected host.", http.StatusForbidden)
			return
		}
		// Behind a trusted TLS-terminating proxy, every per-address limiter
		// (core's and PocketBase's) keys on the client the proxy reports.
		if proxy != nil {
			r.RemoteAddr = proxy.remoteAddr(r)
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "https://"+matchedDomain {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "Unexpected origin.", http.StatusForbidden)
			return
		}
		// Refuse escaped separators and dot paths rather than relying on downstream
		// router canonicalization to agree with this security boundary.
		// Public-only custom domains (such as static websites) may receive directory
		// URLs with a single trailing slash (e.g. "/docs/"); allow that exact form
		// when the trimmed path is already clean while still refusing "//", dot
		// segments, backslashes, and encoded separators.
		escaped := strings.ToLower(r.URL.EscapedPath())
		cleanPath := path.Clean(r.URL.Path)
		pathOK := r.URL.Path == cleanPath ||
			(publicOnly && len(r.URL.Path) > 1 && strings.HasSuffix(r.URL.Path, "/") && !strings.HasSuffix(r.URL.Path, "//") && strings.TrimSuffix(r.URL.Path, "/") == cleanPath)
		if !pathOK || strings.Contains(r.URL.Path, "\\") || strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c") {
			w.Header().Set("Cache-Control", "no-store")
			http.NotFound(w, r)
			return
		}
		if publicOnly && isPublicOnlyBlockedPath(r.URL.Path, opts.identityLoginPath) {
			w.Header().Set("Cache-Control", "no-store")
			http.NotFound(w, r)
			return
		}
		isOAuth := !publicOnly && mcp != nil && mcp.handlesRoute(r.Method, r.URL.Path)
		isOTP := !publicOnly && hosted && r.Method == http.MethodPost && (r.URL.Path == "/api/collections/users/request-otp" || r.URL.Path == "/api/collections/users/auth-with-otp" || r.URL.Path == OTPCodePath)
		isIdentityLogin := !publicOnly && hosted && opts.identityLoginPath != "" && r.URL.Path == opts.identityLoginPath && (r.Method == http.MethodGet || r.Method == http.MethodPost)
		if hosted && (r.URL.Path == "/api/collections/users/auth-with-password" || r.URL.Path == "/api/bundle/redeem" || strings.HasPrefix(r.URL.Path, "/bundle/login")) {
			w.Header().Set("Cache-Control", "no-store")
			http.NotFound(w, r)
			return
		}
		// The product policy is the only public allowlist; an unset route denies everything.
		if !isOAuth && !isOTP && (route == nil || !route(r.Method, r.URL.Path)) && !(!publicOnly && uiDev && uiDevRoute(r.Method, r.URL.Path)) {
			w.Header().Set("Cache-Control", "no-store")
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if isOTP {
			w.Header().Set("Cache-Control", "no-store")
			selectedLimiter, clients := emailLimiter, emailClients
			limitName := "email_request"
			if r.URL.Path == "/api/collections/users/auth-with-otp" || r.URL.Path == OTPCodePath {
				selectedLimiter, clients = redemptionLimiter, redemptionClients
				limitName = "email_redemption"
			}
			if clients != nil && !clients.allow(r.RemoteAddr) {
				writeRateLimit(app, w, r, clients.rejection(r.RemoteAddr, "client_"+limitName), "Too many requests. Please try again shortly.")
				return
			}
			if !selectedLimiter.Allow() {
				info := globalInfo
				info.Limit = limitName
				writeRateLimit(app, w, r, info, "Too many requests. Please try again shortly.")
				return
			}
			// Codes are short, so each address also gets its own budget.
			if r.URL.Path == OTPCodePath && !limiter.allow(r.RemoteAddr) {
				writeRateLimit(app, w, r, limiter.rejection(r.RemoteAddr, "public_auth"), "Too many sign-in attempts. Try again shortly.")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
			if r.URL.Path == "/api/collections/users/auth-with-otp" {
				otpMu.Lock()
				defer otpMu.Unlock()
			}
		} else if isIdentityLogin || r.URL.Path == "/api/bundle/redeem" || r.URL.Path == "/api/collections/users/auth-with-password" {
			w.Header().Set("Cache-Control", "no-store")
			if !limiter.allow(r.RemoteAddr) {
				writeRateLimit(app, w, r, limiter.rejection(r.RemoteAddr, "public_auth"), "Too many sign-in attempts. Try again shortly.")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		} else {
			r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
		}
		// Native serving terminates TLS itself; hosted mode has a fixed HTTPS
		// origin at its upstream proxy. Forwarded headers are never authority
		// for identity, origin or scheme, and for the source address only
		// through an explicit HostedProxy above, which has already been applied.
		for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP", keyHeader} {
			r.Header.Del(name)
		}
		r = r.WithContext(context.WithValue(context.WithValue(r.Context(), publicContextKey{}, true), publicOriginContextKey{}, "https://"+matchedDomain))
		if isOAuth {
			mcp.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// publicHTTPHandler never passes plaintext traffic to the application. The
// configured hostname is checked before both ACME and canonical redirects.
func publicHTTPHandler(domain string, challenge func(http.Handler) http.Handler) http.Handler {
	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "Use HTTPS.", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "https://"+domain+r.URL.RequestURI(), http.StatusPermanentRedirect)
	})
	handler := challenge(redirect)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != domain && r.Host != domain+":80" {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "Unexpected host.", http.StatusForbidden)
			return
		}
		handler.ServeHTTP(w, r)
	})
}

type publicServers struct {
	https, http                *http.Server
	tlsListener, plainListener net.Listener
}

func (s *publicServers) close() {
	if s.https != nil {
		_ = s.https.Close()
	}
	if s.http != nil {
		_ = s.http.Close()
	}
	if s.tlsListener != nil {
		_ = s.tlsListener.Close()
	}
	if s.plainListener != nil {
		_ = s.plainListener.Close()
	}
}
func (s *publicServers) shutdown(ctx context.Context) error {
	var errs []error
	if s.http != nil {
		errs = append(errs, s.http.Shutdown(ctx))
	}
	if s.https != nil {
		errs = append(errs, s.https.Shutdown(ctx))
	}
	return errors.Join(errs...)
}

func publicCertificateManager(p *Project, opts ServeOptions) (*autocert.Manager, *tls.Config, error) {
	cache := filepath.Join(p.Cache, "acme")
	if err := os.MkdirAll(cache, 0700); err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(cache, 0700); err != nil {
		return nil, nil, err
	}
	manager := &autocert.Manager{Prompt: autocert.AcceptTOS, Cache: autocert.DirCache(cache), HostPolicy: autocert.HostWhitelist(opts.HTTPSDomain), Email: opts.ACMEEmail}
	tlsConfig := manager.TLSConfig()
	tlsConfig.MinVersion = tls.VersionTLS12
	// HostPolicy only applies to uncached certificates; reject unknown SNI even
	// when a previous domain's certificate remains in the persistent cache.
	getCertificate := tlsConfig.GetCertificate
	tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName != opts.HTTPSDomain {
			return nil, errors.New("unconfigured TLS hostname")
		}
		return getCertificate(hello)
	}
	return manager, tlsConfig, nil
}

func startPublicHTTPS(ctx context.Context, app core.App, p *Project, opts ServeOptions, handler http.Handler, failures chan<- error) (*publicServers, error) {
	manager, tlsConfig, err := publicCertificateManager(p, opts)
	if err != nil {
		return nil, err
	}
	var oauth *mcpOAuth
	if opts.MCP {
		if opts.MCPHandler == nil {
			return nil, errors.New("MCP protocol adapter unavailable")
		}
		oauth, err = newMCPOAuth(app, p, opts.HTTPSDomain, opts.MCPHandler(handler))
		if err != nil {
			return nil, err
		}
	}
	return startPublicListeners(ctx, publicHandlerModeWithUIDev(p.rt, app, opts.HTTPSDomain, handler, false, opts.PublicUIDev, oauth), publicHTTPHandler(opts.HTTPSDomain, manager.HTTPHandler), tlsConfig, ":443", ":80", failures)
}

// Addresses are internal parameters so lifecycle tests can use ephemeral ports.
// The public CLI always binds the standard HTTPS and HTTP ports.
func startPublicListeners(ctx context.Context, handler, plainHandler http.Handler, tlsConfig *tls.Config, tlsAddress, plainAddress string, failures chan<- error) (*publicServers, error) {
	tlsListener, err := net.Listen("tcp", tlsAddress)
	if err != nil {
		return nil, fmt.Errorf("listen on HTTPS port 443 (check permissions and existing services): %w", err)
	}
	plainListener, err := net.Listen("tcp", plainAddress)
	if err != nil {
		_ = tlsListener.Close()
		return nil, fmt.Errorf("listen on HTTP port 80 (check permissions and existing services): %w", err)
	}
	s := &publicServers{tlsListener: tlsListener, plainListener: plainListener}
	s.https = &http.Server{Handler: handler, TLSConfig: tlsConfig, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 5 * time.Minute, WriteTimeout: 5 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
	s.http = &http.Server{Handler: plainHandler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() { failures <- s.https.ServeTLS(tlsListener, "", "") }()
	go func() { failures <- s.http.Serve(plainListener) }()
	return s, nil
}
