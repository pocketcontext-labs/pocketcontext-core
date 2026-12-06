package appserver

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"time"

	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"github.com/golang-jwt/jwt/v5"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestHostedIdentityLoginStartsBrowserTransaction(t *testing.T) {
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
		AuthorizationURL: "https://issuer.example/oidc/authorize",
		TokenURL:         "https://issuer.example/oidc/token",
		RedirectURL:      "https://guest.example/",
	}
	if err := testRT.RegisterHostedIdentityLogin(e, path, login); err != nil {
		t.Fatal(err)
	}
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://guest.example"+path, nil))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	location, err := w.Result().Location()
	if err != nil {
		t.Fatal(err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("invalid transaction cookie: %v", cookies)
	}
	parts := strings.Split(cookies[0].Value, ".")
	if len(parts) != 4 {
		t.Fatal("invalid transaction cookie format")
	}
	challenge := sha256.Sum256([]byte(parts[2]))
	query := location.Query()
	if location.Host != "issuer.example" || query.Get("state") != parts[0] || query.Get("nonce") != parts[1] ||
		query.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(challenge[:]) ||
		query.Get("code_challenge_method") != "S256" {
		t.Fatal("authorization request is missing its transaction parameters")
	}

	r := httptest.NewRequest(http.MethodPost, "https://guest.example"+path, strings.NewReader(`{"code":"example","state":"other"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://guest.example")
	r.AddCookie(cookies[0])
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("mismatched transaction: %d %s", w.Code, w.Body)
	}
}

func TestHostedIdentityLoginIssuesLocalSession(t *testing.T) {
	a := newTestApp(t)
	cfg := syntheticHostedConfig()
	cfg.OwnerEmail = a.user.Email()
	if err := configureHosted(testRT, a.app, "guest.example", cfg, false); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const clientID = "workspace-a"
	const subject = "external-owner"
	const callback = "https://guest.example/"
	const path = "/api/fixture/identity-login"
	type transaction struct{ nonce, challenge string }
	var expected atomic.Pointer[transaction]
	var exchanges atomic.Int32
	issuer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		parameters := expected.Load()
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f := r.PostForm
		digest := sha256.Sum256([]byte(f.Get("code_verifier")))
		if r.Method != http.MethodPost || r.URL.Path != "/token" ||
			f.Get("grant_type") != "authorization_code" || f.Get("client_id") != clientID ||
			f.Get("redirect_uri") != callback || f.Get("code") != "example-code" ||
			parameters == nil || base64.RawURLEncoding.EncodeToString(digest[:]) != parameters.challenge {
			t.Error("invalid token exchange")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		now := time.Now()
		claims := hostedIdentityClaims{
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: "https://" + r.Host, Subject: subject, Audience: jwt.ClaimStrings{clientID},
				IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
			},
			Nonce: parameters.nonce,
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = "active"
		signed, err := token.SignedString(key)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": signed})
	}))
	issuer.StartTLS()
	defer issuer.Close()
	r, err := apis.NewRouter(a.app)
	if err != nil {
		t.Fatal(err)
	}
	e := &core.ServeEvent{App: a.app, Router: r}
	login := HostedIdentityLogin{
		Binding: HostedIdentityBinding{Issuer: issuer.URL, Audience: clientID, Subject: subject,
			Keys: map[string]*rsa.PublicKey{"active": &key.PublicKey}},
		AuthorizationURL: issuer.URL + "/", TokenURL: issuer.URL + "/token", RedirectURL: callback,
	}
	if err := testRT.registerHostedIdentityLogin(e, path, login, issuer.Client()); err != nil {
		t.Fatal(err)
	}
	mux, err := r.BuildMux()
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://guest.example"+path, nil))
	location, err := w.Result().Location()
	if err != nil || w.Code != http.StatusSeeOther {
		t.Fatalf("start login failed: %d %v", w.Code, err)
	}
	query := location.Query()
	expected.Store(&transaction{nonce: query.Get("nonce"), challenge: query.Get("code_challenge")})
	body, err := json.Marshal(map[string]string{"code": "example-code", "state": query.Get("state")})
	if err != nil {
		t.Fatal(err)
	}
	redeem := func(origin string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "https://guest.example"+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.AddCookie(w.Result().Cookies()[0])
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, req)
		return response
	}
	if got := redeem("https://other.example"); got.Code != http.StatusForbidden || exchanges.Load() != 0 {
		t.Fatal("foreign origin reached the exchange")
	}
	response := redeem("https://guest.example")
	if response.Code != http.StatusOK || exchanges.Load() != 1 {
		t.Fatalf("exchange failed: HTTP %d: %s", response.Code, response.Body)
	}
	var result struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	owner, err := a.app.FindAuthRecordByToken(result.Token, core.TokenTypeAuth)
	if err != nil || owner.Id != a.user.Id {
		t.Fatalf("session is not for the existing hosted owner: %v", err)
	}
}

func TestHostedIdentityLoginRejectsForgedCookieAndRateLimits(t *testing.T) {
	const domain = "guest.example"
	const path = "/api/fixture/identity-login"
	rt, err := New(fixtureConfig(func(method, p string) bool {
		return fixturePublicRoute(method, p) || p == path && (method == http.MethodGet || method == http.MethodPost)
	}))
	if err != nil {
		t.Fatal(err)
	}
	a := newTestAppRT(t, rt)
	var exchanges atomic.Int32
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer issuer.Close()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &HostedConfig{
		OwnerEmail:        a.user.Email(),
		IdentityLoginPath: path,
		IdentityLogin: &HostedIdentityLogin{
			Binding: HostedIdentityBinding{
				Issuer: issuer.URL, Audience: "workspace-a", Subject: "owner-a",
				Keys: map[string]*rsa.PublicKey{"active": &key.PublicKey},
			},
			AuthorizationURL: issuer.URL + "/", TokenURL: issuer.URL + "/token", RedirectURL: "https://" + domain + "/",
		},
	}
	server, err := rt.NewTestServer(a.app, TestServerOptions{Hosted: true, HostedConfig: cfg, Domain: domain})
	if err != nil {
		t.Fatal(err)
	}
	public := server.Public()

	// 1. Forged cookie (even with 4x43-char segments) must be rejected before contacting TokenURL.
	seg := strings.Repeat("a", 43)
	forgedCookie := &http.Cookie{Name: identityLoginCookie, Value: seg + "." + seg + "." + seg + "." + seg}
	req := httptest.NewRequest(http.MethodPost, "https://"+domain+path, strings.NewReader(`{"code":"abc","state":"`+seg+`"}`))
	req.Host = domain
	req.RemoteAddr = "198.51.100.10:12345"
	req.Header.Set("Origin", "https://"+domain)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(forgedCookie)
	w := httptest.NewRecorder()
	public.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || exchanges.Load() != 0 {
		t.Fatalf("forged cookie: status=%d exchanges=%d body=%s", w.Code, exchanges.Load(), w.Body)
	}

	// 2. Public auth rate limit must throttle repeated requests to the identity login path.
	throttled := false
	for range 15 {
		r := httptest.NewRequest(http.MethodPost, "https://"+domain+path, strings.NewReader(`{"code":"abc","state":"`+seg+`"}`))
		r.Host = domain
		r.RemoteAddr = "198.51.100.11:12345"
		r.Header.Set("Origin", "https://"+domain)
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(forgedCookie)
		rec := httptest.NewRecorder()
		public.ServeHTTP(rec, r)
		if rec.Code == http.StatusTooManyRequests {
			throttled = true
			break
		}
	}
	if !throttled {
		t.Fatal("expected publicAuthLimiter to throttle identity login route")
	}
	if exchanges.Load() != 0 {
		t.Fatalf("forged cookies must never reach token endpoint, got %d", exchanges.Load())
	}
}

func TestHostedEmailCodeWorksWithIdentityProviderOffline(t *testing.T) {
	const domain = "knowledge.example.com"
	const path = "/api/fixture/identity-login"
	rt, err := New(fixtureConfig(func(method, p string) bool {
		return fixturePublicRoute(method, p) || p == path && (method == http.MethodGet || method == http.MethodPost)
	}))
	if err != nil {
		t.Fatal(err)
	}
	a := newTestAppRT(t, rt)
	unavailable := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("email sign-in reached the identity provider")
	}))
	origin := unavailable.URL
	unavailable.Close()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mail := make(chan string, 1)
	config := &HostedConfig{
		OwnerEmail: a.user.Email(),
		SendSignInCode: func(code string) error {
			mail <- code
			return nil
		},
		IdentityLoginPath: path,
		IdentityLogin: &HostedIdentityLogin{
			Binding: HostedIdentityBinding{Issuer: origin, Audience: "workspace-a",
				Subject: "owner-a", Keys: map[string]*rsa.PublicKey{"active": &key.PublicKey}},
			AuthorizationURL: origin + "/", TokenURL: origin + "/token", RedirectURL: "https://" + domain + "/",
		},
	}
	server, err := rt.NewTestServer(a.app, TestServerOptions{Hosted: true, HostedConfig: config, Domain: domain})
	if err != nil {
		t.Fatal(err)
	}
	public := server.Public()
	mode := hostedRequest(public, "GET", "/api/bundle/auth-mode", "")
	if !strings.Contains(mode.Body.String(), `"identitySignIn":true`) || !strings.Contains(mode.Body.String(), `"codeOnly":true`) {
		t.Fatalf("both sign-in options should be available: %s", mode.Body)
	}
	request := requestOTP(public, a.user.Email())
	var reply struct{ OTPID string }
	if request.Code != http.StatusOK || json.Unmarshal(request.Body.Bytes(), &reply) != nil {
		t.Fatal("email code request failed")
	}
	select {
	case code := <-mail:
		if status, _ := redeemCode(public, reply.OTPID, code); status != http.StatusOK {
			t.Fatalf("email redemption failed with HTTP %d", status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("email code not delivered")
	}
}
