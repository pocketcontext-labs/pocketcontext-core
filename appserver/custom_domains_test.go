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
