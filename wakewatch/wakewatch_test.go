package wakewatch

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pocketcontext-labs/pocketcontext-core/wakestream"
)

func TestRunReceivesWakeAndRunsDryRunOnce(t *testing.T) {
	t.Setenv("DROP_WAKE_SECRET", "")
	t.Setenv("DROP_APP_ID", "local")
	b := wakestream.New(wakestream.Config{
		KeyPath:            filepath.Join(t.TempDir(), "wake.key"),
		DisableDropForward: true,
		Keepalive:          50 * time.Millisecond,
	})
	tok, _, err := b.MintToken(false, []string{"item_42"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == wakestream.PublicPath {
			_ = b.ServeSSE(w, r)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	go func() {
		time.Sleep(80 * time.Millisecond)
		b.Ring("item_42")
	}()

	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	err = Run(ctx, Options{
		BaseURL:   srv.URL,
		WakeToken: tok,
		Target:    Target{Runner: "claude", MCPServer: "demo"},
		BuildPrompt: func(ev DoorbellEvent) string {
			return "Handle topic " + ev.Topic
		},
		DryRun: true,
		Once:   true,
		Out:    &out,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, `topic="item_42"`) || !strings.Contains(text, `Handle topic item_42`) {
		t.Fatalf("unexpected watch output:\n%s", text)
	}
}

func TestNormalizeURL(t *testing.T) {
	cases := []struct {
		in   string
		ok   bool
		want string
	}{
		{"https://forms.example.com", true, "https://forms.example.com"},
		{"https://FORMS.example.com/", true, "https://forms.example.com"},
		{"http://127.0.0.1:8104", true, "http://127.0.0.1:8104"},
		{"http://example.com", false, ""},
		{"https://forms.example.com/path", false, ""},
	}
	for _, tc := range cases {
		got, err := NormalizeURL(tc.in)
		if (err == nil) != tc.ok || (tc.ok && got != tc.want) {
			t.Errorf("NormalizeURL(%q) = (%q, %v), want (%q, ok=%v)", tc.in, got, err, tc.want, tc.ok)
		}
	}
}
