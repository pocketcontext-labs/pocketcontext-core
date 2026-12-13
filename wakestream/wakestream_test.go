package wakestream

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMintVerifyAndTopicScope(t *testing.T) {
	t.Setenv("DROP_WAKE_SECRET", "")
	t.Setenv("DROP_APP_ID", "d-app000000000001")
	b := New(Config{
		KeyPath:            filepath.Join(t.TempDir(), "wake.key"),
		DisableDropForward: true,
	})

	tok, topics, err := b.MintToken(false, []string{"form_a", "form_b,form_a"})
	if err != nil {
		t.Fatalf("MintToken: %v", err)
	}
	if !strings.HasPrefix(tok, TokenPrefix) {
		t.Fatalf("unexpected token prefix: %q", tok)
	}
	if len(topics) != 2 || topics[0] != "form_a" || topics[1] != "form_b" {
		t.Fatalf("unexpected sanitized topics: %v", topics)
	}
	payload, ok := b.VerifyToken(tok)
	if !ok || payload.App != "d-app000000000001" || len(payload.Topics) != 2 {
		t.Fatalf("VerifyToken failed: ok=%v payload=%+v", ok, payload)
	}

	// Rotating key invalidates previous token.
	tok2, _, err := b.MintToken(true, nil)
	if err != nil {
		t.Fatalf("MintToken rotate: %v", err)
	}
	if _, ok := b.VerifyToken(tok); ok {
		t.Fatal("expected rotated key to invalidate old token")
	}
	if _, ok := b.VerifyToken(tok2); !ok {
		t.Fatal("expected new token to verify")
	}
}

func TestSSESubscribeTopicFilteringAndDropForward(t *testing.T) {
	t.Setenv("DROP_WAKE_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("DROP_APP_ID", "d-app000000000002")

	var forwarded atomic.Int32
	var lastTopic atomic.Value
	hostSvc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == GuestForwardPath {
			var body struct {
				Topic string `json:"topic"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			lastTopic.Store(body.Topic)
			forwarded.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer hostSvc.Close()

	b := New(Config{
		DropEndpoint: hostSvc.URL,
		Keepalive:    50 * time.Millisecond,
	})
	tok, _, err := b.MintToken(false, []string{"form_alpha"})
	if err != nil {
		t.Fatalf("MintToken: %v", err)
	}

	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = b.ServeSSE(w, r)
	}))
	defer sseSrv.Close()

	// Unauthorized request rejected.
	respBad, err := http.Get(sseSrv.URL + PublicPath)
	if err != nil {
		t.Fatal(err)
	}
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", respBad.StatusCode)
	}

	// Out-of-scope topic rejected.
	reqBadTopic, _ := http.NewRequest(http.MethodGet, sseSrv.URL+PublicPath+"?topics=form_other", nil)
	reqBadTopic.Header.Set("X-Drop-Wake-Token", tok)
	respBadTopic, err := http.DefaultClient.Do(reqBadTopic)
	if err != nil {
		t.Fatal(err)
	}
	respBadTopic.Body.Close()
	if respBadTopic.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for out-of-scope topic, got %d", respBadTopic.StatusCode)
	}

	// Valid SSE subscription receives matching topic and ignores non-matching topic.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, sseSrv.URL+PublicPath, nil)
	req.Header.Set("X-Drop-Wake-Token", tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 SSE, got %d", resp.StatusCode)
	}

	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, ": connected ") {
		t.Fatalf("expected connected comment, got %q err=%v", line, err)
	}
	_, _ = reader.ReadString('\n')

	// Ring unrelated topic, then matching topic.
	b.Ring("form_beta")
	b.Ring("form_alpha")

	var gotData string
	for i := 0; i < 10; i++ {
		l, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("reading SSE: %v", err)
		}
		if strings.HasPrefix(l, "data: ") {
			gotData = strings.TrimSpace(strings.TrimPrefix(l, "data: "))
			break
		}
	}
	if !strings.Contains(gotData, `"topic":"form_alpha"`) {
		t.Fatalf("expected form_alpha wake event, got %q", gotData)
	}

	// Verify Drop host-services forward fired.
	deadline := time.Now().Add(2 * time.Second)
	for forwarded.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if forwarded.Load() < 2 {
		t.Fatalf("expected 2 forwarded drop wakes, got %d", forwarded.Load())
	}
}
