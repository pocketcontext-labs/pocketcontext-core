package wakewebhook

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestUpdateTestAndAsyncNotify(t *testing.T) {
	var gotAuth atomic.Value
	var gotCount atomic.Int32
	var gotEvent atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		var ev Event
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gotEvent.Store(ev)
		gotCount.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	store := filepath.Join(t.TempDir(), "wake-webhook.json")
	d := New(Config{
		StorePath:           store,
		AppName:             "demo",
		Origin:              func() string { return "https://demo.example.test" },
		AllowPrivateTargets: true,
	})

	urlStr := srv.URL + "/hook"
	sec := "top-secret-bearer"
	enabled := true
	topics := []string{"topic_a"}
	st, err := d.Update(UpdateInput{
		URL:     &urlStr,
		Secret:  &sec,
		Enabled: &enabled,
		Topics:  &topics,
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !st.Enabled || !st.URLConfigured || !st.SecretConfigured || st.ReceiverHost != "127.0.0.1" {
		t.Fatalf("unexpected status: %+v", st)
	}

	res, err := d.Test(context.Background(), "topic_a")
	if err != nil || !res.OK || res.StatusCode != http.StatusAccepted {
		t.Fatalf("Test failed: res=%+v err=%v", res, err)
	}
	if gotAuth.Load() != "Bearer top-secret-bearer" {
		t.Fatalf("unexpected auth header: %v", gotAuth.Load())
	}

	// Non-matching topic must be filtered out.
	d.Notify(Event{Event: "item.created", TopicID: "topic_other", RecordID: "r1"})
	time.Sleep(80 * time.Millisecond)
	if gotCount.Load() != 1 {
		t.Fatalf("expected non-matching topic to be skipped, count=%d", gotCount.Load())
	}

	// Matching topic must deliver asynchronously.
	d.Notify(Event{Event: "item.created", TopicID: "topic_a", RecordID: "r2"})
	deadline := time.Now().Add(2 * time.Second)
	for gotCount.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if gotCount.Load() != 2 {
		t.Fatalf("expected async delivery, count=%d", gotCount.Load())
	}
	ev, _ := gotEvent.Load().(Event)
	if ev.RecordID != "r2" || ev.App != "demo" || ev.Origin != "https://demo.example.test" {
		t.Fatalf("unexpected event payload: %+v", ev)
	}

	// Reload from disk preserves settings without exposing secret in Status.
	d2 := New(Config{StorePath: store, AllowPrivateTargets: true})
	st2 := d2.Status()
	if !st2.Enabled || !st2.SecretConfigured || !st2.LastTestOK {
		t.Fatalf("reloaded status mismatch: %+v", st2)
	}
}

func TestRejectsPrivateAndNonHTTPSInProductionMode(t *testing.T) {
	d := New(Config{StorePath: filepath.Join(t.TempDir(), "wh.json")})
	for _, bad := range []string{
		"http://hooks.example.com/abc",
		"https://127.0.0.1/hook",
		"https://localhost/hook",
		"https://169.254.169.254/latest",
		"https://10.0.0.1/hook",
	} {
		u := bad
		if _, err := d.Update(UpdateInput{URL: &u}); err == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
}
