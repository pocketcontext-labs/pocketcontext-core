package appserver

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const identityLoginCookie = "__Host-context-identity-login"

// HostedIdentityLogin configures a public OIDC client for one hosted owner.
// Endpoints are trusted deployment configuration. Authorization and token
// endpoints must belong to the configured issuer's origin.
type HostedIdentityLogin struct {
	Binding                HostedIdentityBinding
	AuthorizationURL       string
	TokenURL               string
	RedirectURL            string
	AdditionalRedirectURLs []string
}

// RegisterHostedIdentityLogin adds GET (begin) and POST (complete) on path.
// The product exposes those methods in its own public route policy. The reader
// at RedirectURL submits the returned code and state as JSON to POST on path.
func (rt *Runtime) RegisterHostedIdentityLogin(e *core.ServeEvent, path string, login HostedIdentityLogin) error {
	client := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return rt.registerHostedIdentityLogin(e, path, login, client)
}

func (rt *Runtime) registerHostedIdentityLogin(e *core.ServeEvent, path string, login HostedIdentityLogin, client *http.Client) error {
	ownerID, _ := e.App.Store().Get(hostedOwnerIDKey).(string)
	issuer := identityHTTPSURL(login.Binding.Issuer)
	authorize := identityHTTPSURL(login.AuthorizationURL)
	token := identityHTTPSURL(login.TokenURL)
	callback := identityHTTPSURL(login.RedirectURL)
	if rt.cfg.Policy.Accounts != AccountsSingle || ownerID == "" || !strings.HasPrefix(path, "/api/") || strings.ContainsAny(path, "{}?#") ||
		issuer == nil || authorize == nil || token == nil || callback == nil ||
		authorize.Host != issuer.Host || token.Host != issuer.Host ||
		login.Binding.Audience == "" || login.Binding.Subject == "" || len(login.Binding.Keys) == 0 {
		return errors.New("invalid hosted identity login configuration")
	}

	callbacks := map[string]string{callback.Host: login.RedirectURL}
	for _, extraRaw := range login.AdditionalRedirectURLs {
		extra := identityHTTPSURL(extraRaw)
		if extra == nil {
			return errors.New("invalid hosted identity login configuration")
		}
		if _, exists := callbacks[extra.Host]; exists {
			return errors.New("invalid hosted identity login configuration")
		}
		callbacks[extra.Host] = extraRaw
	}

	var macKey [32]byte
	if _, err := rand.Read(macKey[:]); err != nil {
		return err
	}
	signTransaction := func(payload string) string {
		mac := hmac.New(sha256.New, macKey[:])
		mac.Write([]byte(payload))
		return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}

	e.Router.GET(path, func(re *core.RequestEvent) error {
		host := strings.TrimSuffix(re.Request.Host, ":443")
		redirectURL, ok := callbacks[host]
		if !ok {
			return re.ForbiddenError("Could not start sign-in.", nil)
		}
		state := identityRandom()
		nonce := identityRandom()
		verifier := identityRandom()
		challenge := sha256.Sum256([]byte(verifier))
		target := *authorize
		target.RawQuery = url.Values{
			"client_id": {login.Binding.Audience}, "redirect_uri": {redirectURL},
			"response_type": {"code"}, "response_mode": {"fragment"}, "scope": {"openid"},
			"state": {state}, "nonce": {nonce},
			"code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])},
		}.Encode()
		payload := strings.Join([]string{state, nonce, verifier}, ".")
		re.Response.Header().Set("Cache-Control", "no-store")
		http.SetCookie(re.Response, identityCookie(payload+"."+signTransaction(payload), 300))
		return re.Redirect(http.StatusSeeOther, target.String())
	})
	e.Router.POST(path, func(re *core.RequestEvent) error {
		re.Response.Header().Set("Cache-Control", "no-store")
		host := strings.TrimSuffix(re.Request.Host, ":443")
		redirectURL, ok := callbacks[host]
		if !ok || re.Request.Header.Get("Origin") != "https://"+host {
			return re.ForbiddenError("Could not complete sign-in.", nil)
		}
		cookie, err := re.Request.Cookie(identityLoginCookie)
		if err != nil {
			return re.BadRequestError("Start sign-in again.", nil)
		}
		parts := strings.Split(cookie.Value, ".")
		if len(parts) != 4 || len(parts[0]) != 43 || len(parts[1]) != 43 || len(parts[2]) != 43 || len(parts[3]) != 43 {
			return re.BadRequestError("Start sign-in again.", nil)
		}
		payload := strings.Join(parts[:3], ".")
		if !hmac.Equal([]byte(parts[3]), []byte(signTransaction(payload))) {
			return re.BadRequestError("Start sign-in again.", nil)
		}
		var form struct {
			Code  string `json:"code"`
			State string `json:"state"`
		}
		if err := re.BindBody(&form); err != nil ||
			subtle.ConstantTimeCompare([]byte(form.State), []byte(parts[0])) != 1 ||
			form.Code == "" || len(form.Code) > 1024 {
			return re.BadRequestError("Start sign-in again.", nil)
		}
		http.SetCookie(re.Response, identityCookie("", -1))
		fields := url.Values{
			"grant_type": {"authorization_code"}, "client_id": {login.Binding.Audience},
			"redirect_uri": {redirectURL}, "code": {form.Code}, "code_verifier": {parts[2]},
		}
		request, err := http.NewRequestWithContext(re.Request.Context(), http.MethodPost, token.String(), strings.NewReader(fields.Encode()))
		if err != nil {
			return re.InternalServerError("Could not complete sign-in.", nil)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response, err := client.Do(request)
		if err != nil {
			return re.BadRequestError("Identity provider unavailable. Try again or use the email code.", nil)
		}
		defer response.Body.Close()
		var result struct {
			IDToken string `json:"id_token"`
		}
		if response.StatusCode != http.StatusOK ||
			json.NewDecoder(io.LimitReader(response.Body, 16<<10)).Decode(&result) != nil ||
			login.Binding.Verify(result.IDToken, parts[1]) != nil {
			return re.ForbiddenError("Could not complete sign-in.", nil)
		}
		record, err := re.App.FindRecordById("users", ownerID)
		if err != nil || !rt.IsOwner(re.App, record) {
			return re.ForbiddenError("Could not complete sign-in.", nil)
		}
		return apis.RecordAuthResponse(re, record, core.MFAMethodOAuth2, nil)
	})
	return nil
}

func identityHTTPSURL(value string) *url.URL {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil
	}
	return u
}

func identityRandom() string {
	var bytes [32]byte
	rand.Read(bytes[:])
	return base64.RawURLEncoding.EncodeToString(bytes[:])
}

func identityCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: identityLoginCookie, Value: value, MaxAge: maxAge, Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	}
}

func (l *localRoutes) registerIdentityLogin(e *core.ServeEvent, config *HostedConfig) error {
	if config.IdentityLogin == nil {
		return nil
	}
	if err := l.p.rt.RegisterHostedIdentityLogin(e, config.IdentityLoginPath, *config.IdentityLogin); err != nil {
		return err
	}
	l.identityLogin = true
	return nil
}
