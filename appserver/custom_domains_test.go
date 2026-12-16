package appserver

import (
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestHostedAdditionalDomainsRoutingOriginAndOAuth(t *testing.T) {
	a := newTestApp(t)
	cfg := syntheticHostedConfig()
	cfg.OwnerEmail = a.user.Email()
	primary := "app.example.test"
	custom := "links.customer.test"

	var observedOrigin string
	mcpEcho := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observedOrigin, _ = PublicOrigin(r)
		w.WriteHeader(http.StatusOK)
	})
	ts, err := testRT.NewTestServer(a.app, TestServerOptions{
		Domain:            primary,
		AdditionalDomains: []string{custom},
		Cache:             t.TempDir(),
		Hosted:            true,
		MCP:               true,
		HostedConfig:      cfg,
		MCPHandler:        mcpEcho,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Both primary and custom domain are accepted on allowed public routes.
	for _, host := range []string{primary, custom, custom + ":443"} {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+"/api/bundle/auth-mode", nil)
		req.Header.Set("Origin", "https://"+strings.TrimSuffix(host, ":443"))
		w := httptest.NewRecorder()
		ts.Public().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("host %s auth-mode: %d %s", host, w.Code, w.Body.String())
		}
	}

	// Cross-origin between primary and custom domain is rejected.
	cross := httptest.NewRequest(http.MethodGet, "https://"+custom+"/api/bundle/auth-mode", nil)
	cross.Header.Set("Origin", "https://"+primary)
	w := httptest.NewRecorder()
	ts.Public().ServeHTTP(w, cross)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross origin = %d, want 403", w.Code)
	}

	// Unconfigured host is rejected.
	unknown := httptest.NewRequest(http.MethodGet, "https://other.example.test/api/bundle/auth-mode", nil)
	w = httptest.NewRecorder()
	ts.Public().ServeHTTP(w, unknown)
	if w.Code != http.StatusForbidden {
		t.Fatalf("unknown host = %d, want 403", w.Code)
	}

	// OAuth metadata reflects the matched request origin for both domains.
	for _, host := range []string{primary, custom} {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+"/.well-known/oauth-protected-resource/mcp", nil)
		w := httptest.NewRecorder()
		ts.Public().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("metadata %s: %d %s", host, w.Code, w.Body.String())
		}
		var body struct {
			Resource             string   `json:"resource"`
			AuthorizationServers []string `json:"authorization_servers"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		wantOrigin := "https://" + host
		if body.Resource != wantOrigin+"/mcp" || len(body.AuthorizationServers) != 1 || body.AuthorizationServers[0] != wantOrigin {
			t.Fatalf("host %s metadata = %+v, want origin %s", host, body, wantOrigin)
		}

		// Unauthenticated /mcp advertises WWW-Authenticate with the matched origin.
		mcpReq := httptest.NewRequest(http.MethodPost, "https://"+host+"/mcp", strings.NewReader("{}"))
		w = httptest.NewRecorder()
		ts.Public().ServeHTTP(w, mcpReq)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("unauth mcp %s: %d", host, w.Code)
		}
		if got := w.Header().Get("WWW-Authenticate"); !strings.Contains(got, wantOrigin+"/.well-known/oauth-protected-resource/mcp") {
			t.Fatalf("WWW-Authenticate = %q, want %s", got, wantOrigin)
		}
	}
	_ = observedOrigin

	// Instance endpoint exposes additionalPublicURLs.
	instReq := httptest.NewRequest(http.MethodGet, ts.Project().URL()+"/api/bundle/instance", nil)
	instW := httptest.NewRecorder()
	ts.Router().ServeHTTP(instW, instReq)
	if instW.Code != http.StatusOK {
		t.Fatalf("instance: %d %s", instW.Code, instW.Body.String())
	}
	var inst struct {
		PublicURL            string   `json:"publicURL"`
		AdditionalPublicURLs []string `json:"additionalPublicURLs"`
	}
	if err := json.Unmarshal(instW.Body.Bytes(), &inst); err != nil {
		t.Fatal(err)
	}
	if inst.PublicURL != "https://"+primary || len(inst.AdditionalPublicURLs) != 1 || inst.AdditionalPublicURLs[0] != "https://"+custom {
		t.Fatalf("unexpected instance info: %+v", inst)
	}
}

func TestValidateAdditionalDomainsRefusals(t *testing.T) {
	if _, err := validateAdditionalDomains("app.example.test", []string{"app.example.test"}); err == nil {
		t.Fatal("expected primary duplicate to fail")
	}
	if _, err := validateAdditionalDomains("app.example.test", []string{"a.test", "a.test"}); err == nil {
		t.Fatal("expected duplicate extra domain to fail")
	}
	if _, err := validateAdditionalDomains("app.example.test", []string{"UPPER.test"}); err == nil {
		t.Fatal("expected uppercase domain to fail")
	}
	a := newTestApp(t)
	if _, err := testRT.NewTestServer(a.app, TestServerOptions{
		Domain:            "app.example.test",
		AdditionalDomains: []string{"custom.example.test"},
		Hosted:            false,
	}); err == nil {
		t.Fatal("expected non-hosted additional domains to be refused")
	}
}

func TestHostedIdentityLoginSupportsAdditionalRedirectURLs(t *testing.T) {
	a := newTestApp(t)
	cfg := syntheticHostedConfig()
	cfg.OwnerEmail = a.user.Email()
	if err := configureHosted(testRT, a.app, "guest.example", cfg, false); err != nil {
		t.Fatal(err)
	}
	router, err := apis.NewRouter(a.app)
	if err != nil {
		t.Fatal(err)
	}
	e := &core.ServeEvent{App: a.app, Router: router}
	path := "/api/fixture/identity-login"
	login := HostedIdentityLogin{
		Binding: HostedIdentityBinding{
			Issuer: "https://issuer.example", Audience: "guest-a", Subject: "owner-a",
			Keys: map[string]*rsa.PublicKey{"active": {}},
		},
		AuthorizationURL:       "https://issuer.example/oidc/authorize",
		TokenURL:               "https://issuer.example/oidc/token",
		RedirectURL:            "https://guest.example/",
		AdditionalRedirectURLs: []string{"https://links.custom.example/"},
	}
	if err := testRT.RegisterHostedIdentityLogin(e, path, login); err != nil {
		t.Fatal(err)
	}
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	// Custom domain starts OIDC with its own redirect_uri.
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://links.custom.example"+path, nil))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("custom start: %d %s", w.Code, w.Body.String())
	}
	loc, err := w.Result().Location()
	if err != nil {
		t.Fatal(err)
	}
	if got := loc.Query().Get("redirect_uri"); got != "https://links.custom.example/" {
		t.Fatalf("redirect_uri = %q, want custom redirect", got)
	}

	// Cross-origin POST is rejected.
	r := httptest.NewRequest(http.MethodPost, "https://links.custom.example"+path, strings.NewReader(`{"code":"x","state":"y"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://guest.example")
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin complete = %d, want 403", w.Code)
	}
}

func assertNeutralNotFoundNoBrand(t *testing.T, label string, w *httptest.ResponseRecorder, forbidden ...string) {
	t.Helper()
	if w.Code != http.StatusNotFound {
		t.Fatalf("%s: status = %d, want 404 (body=%q)", label, w.Code, w.Body.String())
	}
	if auth := w.Header().Get("WWW-Authenticate"); auth != "" {
		t.Fatalf("%s: unexpected WWW-Authenticate header %q", label, auth)
	}
	bodyLower := strings.ToLower(w.Body.String())
	for _, token := range forbidden {
		needle := strings.ToLower(token)
		if strings.Contains(bodyLower, needle) {
			t.Fatalf("%s: response body leaked %q: %q", label, token, w.Body.String())
		}
		for k, vals := range w.Header() {
			if strings.Contains(strings.ToLower(k), needle) {
				t.Fatalf("%s: response header name leaked %q: %q", label, token, k)
			}
			for _, v := range vals {
				if strings.Contains(strings.ToLower(v), needle) {
					t.Fatalf("%s: response header %s leaked %q: %q", label, k, token, v)
				}
			}
		}
	}
}

func TestHostedPublicOnlyDomainsIsolation(t *testing.T) {
	a := newTestApp(t)
	primary := "app.example.test"
	publicOnly := "site.customer.test"
	identityPath := "/api/fixture/identity-login"

	cfg := fixtureConfig(func(method, p string) bool {
		if p == identityPath {
			return method == http.MethodGet || method == http.MethodPost
		}
		if (method == http.MethodGet || method == http.MethodHead) && p == "/public-page" {
			return true
		}
		return fixturePublicRoute(method, p)
	})
	cfg.Hooks.Routes = func(e *core.ServeEvent) error {
		e.Router.GET("/public-page", func(re *core.RequestEvent) error {
			origin, _ := PublicOrigin(re.Request)
			return re.String(http.StatusOK, "PUBLIC_OK:"+origin)
		})
		return nil
	}
	rt, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	hostedCfg := syntheticHostedConfig()
	hostedCfg.OwnerEmail = a.user.Email()
	hostedCfg.IdentityLoginPath = identityPath
	hostedCfg.IdentityLogin = &HostedIdentityLogin{
		Binding: HostedIdentityBinding{
			Issuer: "https://issuer.example", Audience: "guest-a", Subject: "owner-a",
			Keys: map[string]*rsa.PublicKey{"active": {}},
		},
		AuthorizationURL: "https://issuer.example/oidc/authorize",
		TokenURL:         "https://issuer.example/oidc/token",
		RedirectURL:      "https://" + primary + "/",
	}

	mcpEcho := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	ts, err := rt.NewTestServer(a.app, TestServerOptions{
		Domain:            primary,
		PublicOnlyDomains: []string{publicOnly},
		Cache:             t.TempDir(),
		Hosted:            true,
		MCP:               true,
		HostedConfig:      hostedCfg,
		MCPHandler:        mcpEcho,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Public-only custom domain serves allowed public routes and /up.
	for _, host := range []string{publicOnly, publicOnly + ":443"} {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+"/public-page", nil)
		req.Header.Set("Origin", "https://"+publicOnly)
		w := httptest.NewRecorder()
		ts.Public().ServeHTTP(w, req)
		if w.Code != http.StatusOK || w.Body.String() != "PUBLIC_OK:https://"+publicOnly {
			t.Fatalf("host %s /public-page: %d %q", host, w.Code, w.Body.String())
		}
	}
	upW := httptest.NewRecorder()
	ts.Public().ServeHTTP(upW, httptest.NewRequest(http.MethodGet, "https://"+publicOnly+"/up", nil))
	if upW.Code != http.StatusOK {
		t.Fatalf("custom domain /up = %d, want 200", upW.Code)
	}

	// Cross-origin requests in either direction are rejected.
	for _, tc := range []struct{ host, origin string }{
		{publicOnly, "https://" + primary},
		{primary, "https://" + publicOnly},
	} {
		req := httptest.NewRequest(http.MethodGet, "https://"+tc.host+"/public-page", nil)
		req.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		ts.Public().ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("cross origin %s<-%s = %d, want 403", tc.host, tc.origin, w.Code)
		}
	}

	// All core MCP/OAuth/bundle/auth/maintenance surfaces return neutral 404 on the public-only domain.
	blocked := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/mcp", ""},
		{http.MethodPost, "/mcp", "{}"},
		{http.MethodDelete, "/mcp", ""},
		{http.MethodGet, "/.well-known/oauth-protected-resource", ""},
		{http.MethodGet, "/.well-known/oauth-protected-resource/mcp", ""},
		{http.MethodGet, "/.well-known/oauth-authorization-server", ""},
		{http.MethodGet, "/oauth/authorize", ""},
		{http.MethodPost, "/oauth/authorize", ""},
		{http.MethodPost, "/oauth/register", `{"redirect_uris":["https://client.example/cb"]}`},
		{http.MethodPost, "/oauth/token", ""},
		{http.MethodPost, "/oauth/revoke", ""},
		{http.MethodGet, "/oauth/connections", ""},
		{http.MethodGet, "/oauth/app.js", ""},
		{http.MethodGet, "/bundle", ""},
		{http.MethodGet, "/bundle/", ""},
		{http.MethodGet, "/bundle/login", ""},
		{http.MethodGet, "/bundle/login.js", ""},
		{http.MethodGet, "/api/bundle/auth-mode", ""},
		{http.MethodGet, "/api/bundle/instance", ""},
		{http.MethodPost, "/api/bundle/redeem", `{"code":"abc"}`},
		{http.MethodGet, "/api/context/maintenance", ""},
		{http.MethodPut, "/api/context/maintenance", `{"readOnly":true,"expectedGeneration":0}`},
		{http.MethodGet, identityPath, ""},
		{http.MethodPost, identityPath, `{"code":"x","state":"y"}`},
		{http.MethodPost, "/api/collections/users/request-otp", `{"email":"owner@example.test"}`},
		{http.MethodPost, "/api/collections/users/auth-with-otp", `{"otpId":"x","password":"y"}`},
		{http.MethodPost, OTPCodePath, `{"otpId":"x","code":"123456"}`},
		{http.MethodPost, "/api/collections/users/auth-refresh", ""},
	}
	forbiddenTokens := []string{"PocketContext", "Fixture memory", "Fixture", "oauth", "invalid_token"}
	for _, tc := range blocked {
		req := httptest.NewRequest(tc.method, "https://"+publicOnly+tc.path, strings.NewReader(tc.body))
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		ts.Public().ServeHTTP(w, req)
		assertNeutralNotFoundNoBrand(t, tc.method+" "+tc.path+" on "+publicOnly, w, forbiddenTokens...)
	}

	// Hammering blocked OTP/identity paths on the public-only domain must NOT exhaust rate limiters on primary.
	for range 20 {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "https://"+publicOnly+"/api/collections/users/request-otp", strings.NewReader(`{"email":"owner@example.test"}`))
		req.RemoteAddr = "203.0.113.9:1234"
		ts.Public().ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("repeated request-otp on public-only = %d, want 404", w.Code)
		}
		w = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "https://"+publicOnly+identityPath, nil)
		req.RemoteAddr = "203.0.113.9:1234"
		ts.Public().ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("repeated identity login on public-only = %d, want 404", w.Code)
		}
	}

	// Primary domain keeps full OAuth, MCP, auth-mode, and identity login working normally.
	w := httptest.NewRecorder()
	ts.Public().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://"+primary+"/.well-known/oauth-protected-resource/mcp", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("primary protected-resource = %d %s", w.Code, w.Body.String())
	}
	var pr struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		ResourceName         string   `json:"resource_name"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pr); err != nil {
		t.Fatal(err)
	}
	if pr.Resource != "https://"+primary+"/mcp" || len(pr.AuthorizationServers) != 1 || pr.AuthorizationServers[0] != "https://"+primary || pr.ResourceName != "Fixture memory" {
		t.Fatalf("unexpected primary metadata: %+v", pr)
	}

	w = httptest.NewRecorder()
	ts.Public().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://"+primary+"/.well-known/oauth-authorization-server", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"issuer":"https://`+primary+`"`) {
		t.Fatalf("primary auth-server metadata = %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	ts.Public().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://"+primary+"/oauth/authorize", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("primary /oauth/authorize = %d, want 400", w.Code)
	}

	w = httptest.NewRecorder()
	ts.Public().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "https://"+primary+"/mcp", strings.NewReader("{}")))
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Header().Get("WWW-Authenticate"), "https://"+primary+"/.well-known/oauth-protected-resource/mcp") {
		t.Fatalf("primary /mcp = %d hdr=%q", w.Code, w.Header().Get("WWW-Authenticate"))
	}

	w = httptest.NewRecorder()
	ts.Public().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://"+primary+"/api/bundle/auth-mode", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("primary auth-mode = %d %s", w.Code, w.Body.String())
	}

	idReq := httptest.NewRequest(http.MethodGet, "https://"+primary+identityPath, nil)
	idReq.RemoteAddr = "203.0.113.9:1234"
	w = httptest.NewRecorder()
	ts.Public().ServeHTTP(w, idReq)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("primary identity login = %d, want 303", w.Code)
	}

	// Local instance endpoint reports publicOnlyURLs separately from additionalPublicURLs.
	instW := httptest.NewRecorder()
	ts.Router().ServeHTTP(instW, httptest.NewRequest(http.MethodGet, ts.Project().URL()+"/api/bundle/instance", nil))
	if instW.Code != http.StatusOK {
		t.Fatalf("instance: %d %s", instW.Code, instW.Body.String())
	}
	var inst struct {
		PublicURL            string   `json:"publicURL"`
		AdditionalPublicURLs []string `json:"additionalPublicURLs"`
		PublicOnlyURLs       []string `json:"publicOnlyURLs"`
	}
	if err := json.Unmarshal(instW.Body.Bytes(), &inst); err != nil {
		t.Fatal(err)
	}
	if inst.PublicURL != "https://"+primary || len(inst.AdditionalPublicURLs) != 0 || len(inst.PublicOnlyURLs) != 1 || inst.PublicOnlyURLs[0] != "https://"+publicOnly {
		t.Fatalf("unexpected instance info: %+v", inst)
	}
}

func TestValidatePublicOnlyDomainsRefusals(t *testing.T) {
	if _, _, err := validateHostedDomains("app.example.test", nil, []string{"app.example.test"}); err == nil {
		t.Fatal("expected primary duplicate in public-only domains to fail")
	}
	if _, _, err := validateHostedDomains("app.example.test", []string{"shared.test"}, []string{"shared.test"}); err == nil {
		t.Fatal("expected overlap between additional and public-only domains to fail")
	}
	if _, _, err := validateHostedDomains("app.example.test", nil, []string{"a.test", "a.test"}); err == nil {
		t.Fatal("expected duplicate public-only domain to fail")
	}
	if _, _, err := validateHostedDomains("app.example.test", nil, []string{"UPPER.test"}); err == nil {
		t.Fatal("expected uppercase public-only domain to fail")
	}
	a := newTestApp(t)
	if _, err := testRT.NewTestServer(a.app, TestServerOptions{
		Domain:            "app.example.test",
		PublicOnlyDomains: []string{"custom.example.test"},
		Hosted:            false,
	}); err == nil {
		t.Fatal("expected non-hosted public-only domains to be refused")
	}
}

func TestHostedPublicOnlyDomainsTrailingSlash(t *testing.T) {
	a := newTestApp(t)
	primary := "app.example.test"
	publicOnly := "site.customer.test"
	identityPath := "/api/fixture/identity-login"

	cfg := fixtureConfig(func(method, p string) bool {
		if method == http.MethodGet || method == http.MethodHead {
			if p == "/docs" || p == "/docs/" || p == "/docs/guide/" {
				return true
			}
		}
		return fixturePublicRoute(method, p)
	})
	cfg.Hooks.Routes = func(e *core.ServeEvent) error {
		e.Router.BindFunc(func(re *core.RequestEvent) error {
			if re.Request.Host == publicOnly && (re.Request.URL.Path == "/docs" || re.Request.URL.Path == "/docs/" || re.Request.URL.Path == "/docs/guide/") {
				return re.String(http.StatusOK, "SITE:"+re.Request.URL.Path)
			}
			return re.Next()
		})
		return nil
	}
	rt, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	hostedCfg := syntheticHostedConfig()
	hostedCfg.OwnerEmail = a.user.Email()
	hostedCfg.IdentityLoginPath = identityPath
	ts, err := rt.NewTestServer(a.app, TestServerOptions{
		Domain:            primary,
		PublicOnlyDomains: []string{publicOnly},
		Cache:             t.TempDir(),
		Hosted:            true,
		HostedConfig:      hostedCfg,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Clean directory URLs with a single trailing slash succeed on public-only domains.
	for _, p := range []string{"/docs", "/docs/", "/docs/guide/"} {
		w := httptest.NewRecorder()
		ts.Public().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://"+publicOnly+p, nil))
		if w.Code != http.StatusOK || w.Body.String() != "SITE:"+p {
			t.Fatalf("public-only %s = %d %q, want 200 %q", p, w.Code, w.Body.String(), "SITE:"+p)
		}
	}

	// Primary domain keeps strict path.Clean rejection for trailing slashes.
	for _, p := range []string{"/docs/", "/docs/guide/"} {
		w := httptest.NewRecorder()
		ts.Public().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://"+primary+p, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("primary %s = %d, want 404", p, w.Code)
		}
	}

	// Double slashes, dot segments, backslashes, encoded slashes, and blocked prefixes
	// with trailing slashes remain refused on public-only domains.
	refused := []string{
		"//",
		"/docs//",
		"//docs/",
		"/docs//guide/",
		"/docs/./",
		"/docs/../",
		"/docs/%2f/",
		"/docs/%5c/",
		"/mcp/",
		"/oauth/",
		"/bundle/",
		"/api/bundle/",
		"/api/context/maintenance/",
		"/api/collections/users/",
		identityPath + "/",
	}
	for _, p := range refused {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://"+publicOnly+"/", nil)
		req.URL.Path = p
		if strings.Contains(p, "%") {
			req.URL.RawPath = p
			req.URL.Path = strings.NewReplacer("%2f", "/", "%5c", `\`).Replace(p)
		}
		ts.Public().ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("public-only refused path %q = %d, want 404", p, w.Code)
		}
	}
}
