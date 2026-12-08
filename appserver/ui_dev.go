package appserver

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// uiDevProxy serves only the reader through a separately managed Vite process.
// Application APIs, login links and protected files always stay on the application.
type uiDevProxy struct {
	proxy                   *httputil.ReverseProxy
	local                   *localRoutes
	csp                     string
	publicDomain            string
	additionalPublicDomains []string
}

func newUIDevProxy(raw string, p *Project) (*uiDevProxy, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" ||
		(u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, errors.New("--ui-dev must be http://127.0.0.1:PORT or http://localhost:PORT")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || port == p.Config.Port {
		return nil, fmt.Errorf("--ui-dev needs a port from 1 to 65535 different from the %s port", p.rt.cfg.Identity.DisplayName)
	}
	// Pin localhost to a literal loopback address and never use an environment proxy.
	u.Host = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	u.Path, u.RawPath = "", ""
	d := &uiDevProxy{
		local: &localRoutes{p: p},
		// Vite's reconnect probe uses a blob SharedWorker. This permission and
		// inline refresh scripts/styles apply only to development UI responses.
		csp: fmt.Sprintf("default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; worker-src 'self' blob:; connect-src 'self' ws://127.0.0.1:%d ws://localhost:%d; img-src 'self' blob:; media-src 'self' blob:; font-src 'self'; %sframe-ancestors 'none'; base-uri 'none'; form-action 'self'", p.Config.Port, p.Config.Port, readerFrameSrc(p.rt.cfg.Policy.ReaderFramesSelf)),
	}
	d.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			// Do not give the asset server browser credentials, the local key,
			// forwarding headers or a Referer. Keep Origin so Vite also checks
			// its own WebSocket token after our same-origin check.
			headers := make(http.Header)
			for _, key := range []string{"Accept", "Origin", "Connection", "Upgrade", "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions"} {
				if values := pr.Out.Header.Values(key); len(values) != 0 {
					headers[key] = values
				}
			}
			pr.Out.Header = headers
		},
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       30 * time.Second,
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			for key := range resp.Header {
				if strings.HasPrefix(strings.ToLower(key), "access-control-") {
					resp.Header.Del(key)
				}
			}
			d.headers(resp.Header)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			d.headers(w.Header())
			http.Error(w, "UI development server is unavailable. Start Vite and reload this page.", http.StatusBadGateway)
		},
	}
	return d, nil
}

func (d *uiDevProxy) headers(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Del("ETag")
	h.Del("Last-Modified")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", d.csp)
}

func (d *uiDevProxy) register(e *core.ServeEvent) {
	serve := func(re *core.RequestEvent) error {
		r := re.Request
		// Also check here so a future route/middleware refactor cannot expose
		// development sources or the WebSocket under an unexpected Host.
		expectedOrigin := "http://" + r.Host
		if publicRequest(r) {
			matched, ok := matchPublicDomain(r.Host, d.publicDomain, d.additionalPublicDomains)
			if d.publicDomain == "" || !ok {
				return re.ForbiddenError("Unexpected public UI host.", nil)
			}
			expectedOrigin = "https://" + matched
		} else if !d.local.allowedHost(r.Host) {
			return re.ForbiddenError("Unexpected host.", nil)
		}
		origin := r.Header.Get("Origin")
		if origin != "" && origin != expectedOrigin {
			return re.ForbiddenError("Unexpected UI origin.", nil)
		}
		upgrade := r.Header.Get("Upgrade") != ""
		if r.URL.Path == "/__ui_hmr" {
			if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || origin == "" {
				return re.ForbiddenError("UI hot reload requires a same-origin WebSocket.", nil)
			}
		} else if upgrade {
			return re.ForbiddenError("Unexpected WebSocket path.", nil)
		}
		d.proxy.ServeHTTP(re.Response, r)
		return nil
	}
	// GET includes HEAD in Go's router. Deliberately omit a catch-all and /api,
	// /bundle and /_: Vite must never turn an API error into an HTML response.
	for _, path := range []string{"/{$}", "/index.html", "/src/{path...}", "/assets/{path...}", "/node_modules/{path...}", "/@vite/{path...}", "/@id/{path...}", "/@fs/{path...}", "/@react-refresh", "/__ui_hmr"} {
		e.Router.GET(path, serve)
	}
}

// Public development is an explicit process option, never inferred from proxy headers.
func validatePublicUIDev(opts ServeOptions) error {
	if opts.PublicUIDev && (opts.UIDev == "" || opts.HTTPSDomain == "" || !opts.Headless) {
		return errors.New("--public-ui-dev requires --ui-dev, --domain and --headless")
	}
	if opts.DevHTTPAddress != "" {
		if !opts.Hosted || !opts.PublicUIDev {
			return errors.New("--dev-http-address requires --hosted and --public-ui-dev")
		}
		return ValidateDevHTTPAddress(opts.DevHTTPAddress)
	}
	return nil
}

// ValidateDevHTTPAddress keeps a development TLS-terminating proxy's upstream private.
func ValidateDevHTTPAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	n, portErr := strconv.Atoi(port)
	ip := net.ParseIP(host)
	if err != nil || portErr != nil || n < 1024 || n > 65535 || ip == nil || !ip.IsLoopback() {
		return errors.New("--dev-http-address must be a literal loopback IP with a port from 1024 to 65535")
	}
	return nil
}

func (d *uiDevProxy) allowPublic(domain string, additional ...string) {
	d.publicDomain = domain
	d.additionalPublicDomains = append([]string(nil), additional...)
	ws := []string{"wss://" + domain}
	for _, extra := range additional {
		ws = append(ws, "wss://"+extra)
	}
	d.csp = strings.Replace(d.csp, fmt.Sprintf("ws://127.0.0.1:%d ws://localhost:%d", d.local.p.Config.Port, d.local.p.Config.Port), strings.Join(ws, " "), 1)
}

func uiDevRoute(method, p string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	switch p {
	case "/", "/index.html", "/@react-refresh", "/__ui_hmr":
		return true
	}
	for _, prefix := range []string{"/src/", "/assets/", "/node_modules/", "/@vite/", "/@id/", "/@fs/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}
