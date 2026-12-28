package mirror

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

func TestExtensionOriginPolicy(t *testing.T) {
	p := ExtensionOriginPolicy{
		TokenHeader: "X-Example-Ingest-Token",
		Routes: []RouteRule{
			{Method: http.MethodPost, Path: "/api/ingest/batch"},
			{Method: http.MethodGet, Path: "/api/ingest/ping"},
			{Method: http.MethodHead, Path: "/api/ingest/ping"},
			{Method: http.MethodGet, Path: "/api/ingest/enrichment-queue"},
		},
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}

	makeReq := func(method, path, origin, token string) (*http.Request, *http.Request) {
		in := httptest.NewRequest(method, "https://example.test"+path, nil)
		out := in.Clone(in.Context())
		if origin != "" {
			in.Header.Set("Origin", origin)
			out.Header.Set("Origin", origin)
		}
		if token != "" {
			in.Header.Set("X-Example-Ingest-Token", token)
			out.Header.Set("X-Example-Ingest-Token", token)
		}
		in.Header.Set("Cookie", "pb_auth=secret")
		out.Header.Set("Cookie", "pb_auth=secret")
		in.Header.Set("Authorization", "Bearer user-jwt")
		out.Header.Set("Authorization", "Bearer user-jwt")
		return in, out
	}

	// Allowed chrome-extension origin with token -> strips Origin, Cookie, Authorization
	in, out := makeReq(http.MethodPost, "/api/ingest/batch", "chrome-extension://abcdefghijklmnop", "tok_123")
	if !p.Rewrite(in, out) {
		t.Fatal("expected Rewrite=true for allowlisted extension batch route")
	}
	for _, h := range []string{"Origin", "Cookie", "Authorization"} {
		if got := out.Header.Get(h); got != "" {
			t.Fatalf("expected %s stripped, got %q", h, got)
		}
	}
	if got := out.Header.Get("X-Example-Ingest-Token"); got != "tok_123" {
		t.Fatalf("expected token preserved, got %q", got)
	}

	// Web origin must NOT be rewritten
	in, out = makeReq(http.MethodPost, "/api/ingest/batch", "https://evil.example", "tok_123")
	if p.Rewrite(in, out) {
		t.Fatal("expected Rewrite=false for web origin")
	}
	if out.Header.Get("Origin") != "https://evil.example" {
		t.Fatal("web origin should remain intact for backend Origin guard to reject")
	}

	// Missing token must NOT be rewritten
	in, out = makeReq(http.MethodGet, "/api/ingest/ping", "chrome-extension://abcdefghijklmnop", "")
	if p.Rewrite(in, out) {
		t.Fatal("expected Rewrite=false without token header")
	}

	// Non-allowlisted route must NOT be rewritten
	in, out = makeReq(http.MethodPost, "/api/collections/users/records", "chrome-extension://abcdefghijklmnop", "tok_123")
	if p.Rewrite(in, out) {
		t.Fatal("expected Rewrite=false for non-ingest route")
	}

	// Wrong method on allowlisted path must NOT be rewritten
	in, out = makeReq(http.MethodDelete, "/api/ingest/batch", "chrome-extension://abcdefghijklmnop", "tok_123")
	if p.Rewrite(in, out) {
		t.Fatal("expected Rewrite=false for disallowed method")
	}
}

func TestRecordIDCaseConsistency(t *testing.T) {
	a := RecordID("profiles", "urn:li:fsd_profile:ACoAAAbCdEf")
	b := RecordID("profiles", "urn:li:fsd_profile:acoaaabcdef")
	if a != b {
		t.Fatalf("expected case-folded deterministic RecordID match, got %q vs %q", a, b)
	}
	if len(a) != 15 {
		t.Fatalf("expected 15-char PocketBase ID, got len=%d (%q)", len(a), a)
	}
	if CanonicalKey("Thread", " AbC-123 ") != "thread:abc-123" {
		t.Fatalf("unexpected CanonicalKey: %q", CanonicalKey("Thread", " AbC-123 "))
	}
}

func TestIngestTokens(t *testing.T) {
	plain, display, hash, err := GenerateIngestToken("ex_ing_")
	if err != nil {
		t.Fatalf("GenerateIngestToken: %v", err)
	}
	if !strings.HasPrefix(plain, "ex_ing_") {
		t.Fatalf("expected prefix ex_ing_, got %q", plain)
	}
	if !strings.HasPrefix(plain, display) || len(display) >= len(plain) {
		t.Fatalf("unexpected display prefix %q for %q", display, plain)
	}
	if !VerifyIngestTokenHash(plain, hash) {
		t.Fatal("expected generated token to verify against its hash")
	}
	if VerifyIngestTokenHash(plain+"x", hash) {
		t.Fatal("expected wrong token to fail verification")
	}
}

func TestCheckTextFieldLimits(t *testing.T) {
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap test app: %v", err)
	}
	defer app.ResetBootstrapState()
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	badCol := core.NewBaseCollection("items")
	badCol.Fields.Add(
		&core.TextField{Name: "avatar_data"}, // Max=0 -> implicit 5000!
		&core.TextField{Name: "body"},        // Max=0 -> implicit 5000!
		&core.TextField{Name: "title"},       // short field -> allowed
	)
	if err := app.Save(badCol); err != nil {
		t.Fatalf("save badCol: %v", err)
	}

	violations, err := CheckTextFieldLimits(app, TextFieldLintOptions{})
	if err != nil {
		t.Fatalf("CheckTextFieldLimits: %v", err)
	}
	if len(violations) != 2 {
		t.Fatalf("expected 2 violations (avatar_data, body), got %d: %v", len(violations), violations)
	}

	// Fix both limits -> 0 violations
	badCol.Fields.GetByName("avatar_data").(*core.TextField).Max = 65536
	badCol.Fields.GetByName("body").(*core.TextField).Max = 32768
	if err := app.Save(badCol); err != nil {
		t.Fatalf("save fixed col: %v", err)
	}
	violations, err = CheckTextFieldLimits(app, TextFieldLintOptions{})
	if err != nil {
		t.Fatalf("CheckTextFieldLimits after fix: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("expected 0 violations after fix, got %v", violations)
	}
}

func TestLoopbackProxyTransportSurvivesSuspendResume(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()

	target, _ := url.Parse(backend.URL)
	tr := NewLoopbackProxyTransport()
	proxy := &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
		},
	}
	front := httptest.NewServer(proxy)
	defer front.Close()

	// Warm keep-alive pool
	resp, err := http.Get(front.URL + "/up")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("warm request failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// Simulate microVM suspend: backend drops idle conns and supervisor resets idle pool
	backend.CloseClientConnections()
	tr.CloseIdleConnections()

	// Next request after resume must succeed cleanly without stale socket error
	resp2, err := http.Get(front.URL + "/up")
	if err != nil {
		t.Fatalf("post-resume request failed: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != 200 {
		t.Fatalf("expected 200 after resume, got %d", resp2.StatusCode)
	}
}

func TestCheckMemoryBudget(t *testing.T) {
	rep, err := CheckMemoryBudget(128<<20, 64<<20, func() error {
		buf := make([]byte, 1<<20)
		buf[0] = 1
		return nil
	})
	if err != nil {
		t.Fatalf("expected budget pass, got err=%v (rep=%+v)", err, rep)
	}
}

func TestGlobalSearchPrimitives(t *testing.T) {
	pq := ParseGlobalQuery(`"monthly invoice" hetzner -spam from:"Acme Billing" type:message has:note`, "type", "from", "has")
	if len(pq.Phrases) != 1 || pq.Phrases[0] != "monthly invoice" {
		t.Fatalf("unexpected phrases: %+v", pq.Phrases)
	}
	if len(pq.Terms) != 1 || pq.Terms[0] != "hetzner" {
		t.Fatalf("unexpected terms: %+v", pq.Terms)
	}
	if len(pq.Excludes) != 1 || pq.Excludes[0] != "spam" {
		t.Fatalf("unexpected excludes: %+v", pq.Excludes)
	}
	if got := pq.OperatorValues("from"); len(got) != 1 || got[0] != "Acme Billing" {
		t.Fatalf("unexpected from operator: %+v", got)
	}
	if got := pq.OperatorValues("type"); len(got) != 1 || got[0] != "message" {
		t.Fatalf("unexpected type operator: %+v", got)
	}
	if got := pq.OperatorValues("has"); len(got) != 1 || got[0] != "note" {
		t.Fatalf("unexpected has operator: %+v", got)
	}

	score, ok, matchedFields := ScoreTextFields(pq, []ScoredField{
		{Name: "subject", Text: "Monthly Invoice from Hetzner Cloud", Weight: 4.0},
		{Name: "body", Text: "Receipt attached for December.", Weight: 2.0},
	})
	if !ok || score <= 0 || len(matchedFields) != 1 || matchedFields[0] != "subject" {
		t.Fatalf("expected positive subject match, got score=%v ok=%v fields=%v", score, ok, matchedFields)
	}

	if _, okExcluded, _ := ScoreTextFields(pq, []ScoredField{
		{Name: "subject", Text: "Monthly Invoice Hetzner spam", Weight: 4.0},
	}); okExcluded {
		t.Fatalf("expected -spam exclusion to reject document")
	}

	longText := strings.Repeat("alpha beta gamma ", 15) + "critical Hetzner monthly invoice details " + strings.Repeat("delta epsilon ", 15)
	snippet := BuildCenteredSnippet(longText, pq.HighlightTerms, 100)
	if !strings.Contains(strings.ToLower(snippet), "monthly invoice") {
		t.Fatalf("expected snippet centered around phrase, got %q", snippet)
	}

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	if boost := RecencyScoreBoost("2026-12-27T10:00:00Z", now); boost != 18 {
		t.Fatalf("expected 18 boost for 1-day-old item, got %v", boost)
	}
	if !MatchesDateWindow("2026-12-25T10:00:00Z", "7d", now) {
		t.Fatalf("expected 3-day-old timestamp to match 7d")
	}
	if MatchesDateWindow("2026-10-01T10:00:00Z", "7d", now) {
		t.Fatalf("expected 88-day-old timestamp not to match 7d")
	}
}
