package mirror

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func bootstrapMirrorTestApp(t *testing.T) *core.BaseApp {
	t.Helper()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap test app: %v", err)
	}
	t.Cleanup(func() { app.ResetBootstrapState() })
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	tokCol := core.NewBaseCollection("ingest_tokens")
	tokCol.Fields.Add(
		&core.TextField{Name: "label"},
		&core.TextField{Name: "token_prefix"},
		&core.TextField{Name: "token_hash", Required: true},
		&core.TextField{Name: "last_used_at"},
		&core.TextField{Name: "revoked_at"},
	)
	if err := app.Save(tokCol); err != nil {
		t.Fatalf("save ingest_tokens: %v", err)
	}

	settingsCol := core.NewBaseCollection("app_settings")
	settingsCol.Fields.Add(
		&core.TextField{Name: "key", Required: true},
		&core.TextField{Name: "value_json", Max: 65536},
	)
	if err := app.Save(settingsCol); err != nil {
		t.Fatalf("save app_settings: %v", err)
	}
	return app
}

func TestIngestTokenStoreReadOnlyAndThrottledWrites(t *testing.T) {
	app := bootstrapMirrorTestApp(t)
	now := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)

	if _, err := NewIngestTokenStore(IngestTokenStoreConfig{Prefix: "ex_ing_"}); err == nil {
		t.Fatal("expected error when Collection is empty")
	}
	if _, err := NewIngestTokenStore(IngestTokenStoreConfig{Collection: "ingest_tokens"}); err == nil {
		t.Fatal("expected error when Prefix is empty")
	}

	store, err := NewIngestTokenStore(IngestTokenStoreConfig{
		Collection:    "ingest_tokens",
		Prefix:        "ex_ing_",
		TouchInterval: 1 * time.Hour,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewIngestTokenStore: %v", err)
	}

	created, err := store.Create(app, "  Work Browser\x00 ")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !strings.HasPrefix(created.Secret, "ex_ing_") {
		t.Fatalf("expected ex_ing_ secret, got %q", created.Secret)
	}
	if created.Token.Label != "Work Browser" || !created.Token.Active || created.Token.LastUsedAt != "" {
		t.Fatalf("unexpected token metadata: %+v", created.Token)
	}

	// Read-only auth (e.g. GET /api/ingest/ping) MUST NOT touch last_used_at.
	rec, err := store.AuthenticateReadOnly(app, created.Secret)
	if err != nil || rec == nil {
		t.Fatalf("AuthenticateReadOnly failed: %v", err)
	}
	reloaded, _ := app.FindRecordById("ingest_tokens", created.Token.ID)
	if reloaded.GetString("last_used_at") != "" {
		t.Fatalf("AuthenticateReadOnly wrote last_used_at=%q", reloaded.GetString("last_used_at"))
	}

	// First write-path auth sets last_used_at.
	if _, err := store.AuthenticateWrite(app, created.Secret); err != nil {
		t.Fatalf("AuthenticateWrite 1: %v", err)
	}
	reloaded, _ = app.FindRecordById("ingest_tokens", created.Token.ID)
	want1 := now.Format(time.RFC3339)
	if reloaded.GetString("last_used_at") != want1 {
		t.Fatalf("expected last_used_at=%q, got %q", want1, reloaded.GetString("last_used_at"))
	}

	// Within 1 hour -> throttled, no rewrite.
	now = now.Add(30 * time.Minute)
	if _, err := store.AuthenticateWrite(app, created.Secret); err != nil {
		t.Fatalf("AuthenticateWrite 2: %v", err)
	}
	reloaded, _ = app.FindRecordById("ingest_tokens", created.Token.ID)
	if reloaded.GetString("last_used_at") != want1 {
		t.Fatalf("expected throttled last_used_at=%q, got %q", want1, reloaded.GetString("last_used_at"))
	}

	// After 1 hour -> updated.
	now = now.Add(31 * time.Minute)
	if _, err := store.AuthenticateWrite(app, created.Secret); err != nil {
		t.Fatalf("AuthenticateWrite 3: %v", err)
	}
	reloaded, _ = app.FindRecordById("ingest_tokens", created.Token.ID)
	want2 := now.Format(time.RFC3339)
	if reloaded.GetString("last_used_at") != want2 {
		t.Fatalf("expected updated last_used_at=%q, got %q", want2, reloaded.GetString("last_used_at"))
	}

	// List returns token metadata without secret/hash.
	list, err := store.List(app)
	if err != nil || len(list) != 1 || list[0].ID != created.Token.ID {
		t.Fatalf("unexpected list: %+v err=%v", list, err)
	}

	// Revoke disables both read-only and write authentication.
	revoked, err := store.Revoke(app, created.Token.ID)
	if err != nil || revoked.Active || revoked.RevokedAt == "" {
		t.Fatalf("unexpected revoke result: %+v err=%v", revoked, err)
	}
	if _, err := store.AuthenticateReadOnly(app, created.Secret); err == nil {
		t.Fatal("expected revoked token to fail AuthenticateReadOnly")
	}
	if _, err := store.AuthenticateWrite(app, created.Secret); err == nil {
		t.Fatal("expected revoked token to fail AuthenticateWrite")
	}
}

func TestExtensionStatusStoreReadOnlyAndThrottle(t *testing.T) {
	app := bootstrapMirrorTestApp(t)
	now := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)

	store, err := NewExtensionStatusStore(ExtensionStatusStoreConfig{
		SettingsCollection: "app_settings",
		SettingKey:         "extension_client_status",
		ThrottleInterval:   1 * time.Hour,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewExtensionStatusStore: %v", err)
	}

	// First read-only observation persists initial version.
	if !store.RecordReadOnly(app, " 0.1.0\x00 ", "Browser") {
		t.Fatal("expected first RecordReadOnly to write initial status")
	}
	status, _ := store.Load(app)
	if status.Version != "0.1.0" || status.SeenAt != now.Format(time.RFC3339) {
		t.Fatalf("unexpected status: %+v", status)
	}

	// Even 3 hours later, repeated read-only poll with same version MUST NOT write.
	now = now.Add(3 * time.Hour)
	if store.RecordReadOnly(app, "0.1.0", "Browser") {
		t.Fatal("expected repeated RecordReadOnly with same version to skip write")
	}
	status2, _ := store.Load(app)
	if status2.SeenAt != status.SeenAt {
		t.Fatalf("expected seen_at untouched on read-only poll, got %q vs %q", status2.SeenAt, status.SeenAt)
	}

	// Write path after >= 1h DOES refresh seen_at.
	if !store.RecordWrite(app, "0.1.0", "Browser") {
		t.Fatal("expected RecordWrite after throttle interval to write")
	}
	status3, _ := store.Load(app)
	if status3.SeenAt != now.Format(time.RFC3339) {
		t.Fatalf("expected updated seen_at=%q, got %q", now.Format(time.RFC3339), status3.SeenAt)
	}

	// Immediate version bump writes even on read-only path.
	now = now.Add(5 * time.Minute)
	if !store.RecordReadOnly(app, "0.2.0", "Browser") {
		t.Fatal("expected RecordReadOnly to write when version changed")
	}
	status4, _ := store.Load(app)
	if status4.Version != "0.2.0" {
		t.Fatalf("expected version 0.2.0, got %+v", status4)
	}

	if !IsExtensionUpdateAvailable("0.1.9", "0.2.0") {
		t.Fatal("expected update available for 0.1.9 < 0.2.0")
	}
	if IsExtensionUpdateAvailable("0.2.0", "0.2.0") {
		t.Fatal("expected no update available when equal")
	}
}

func TestStripBinaryMediaAndSchemaLintSuffixes(t *testing.T) {
	payload := map[string]any{
		"items": []any{
			map[string]any{
				"id":               "item1",
				"title":            "Hello",
				"thumbnail_data":   "data:image/jpeg;base64,/9j/4AAQSkZJRg==",
				"avatar_data":      "",
				"logo_data":        strings.Repeat("ABCD", 80),
				"media_thumb_data": "data:image/png;base64,iVBORw0KGgo=",
				"custom_data":      "short-plain-text",
			},
		},
	}

	raw, err := MarshalWithoutBinaryMedia(payload)
	if err != nil {
		t.Fatalf("MarshalWithoutBinaryMedia: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	item := decoded["items"].([]any)[0].(map[string]any)
	for _, forbidden := range []string{"thumbnail_data", "avatar_data", "logo_data", "media_thumb_data"} {
		if _, exists := item[forbidden]; exists {
			t.Fatalf("expected %s to be stripped, got %+v", forbidden, item)
		}
	}
	if item["has_thumbnail"] != true || item["has_logo"] != true || item["has_media_thumb"] != true {
		t.Fatalf("expected has_* indicators set, got %+v", item)
	}
	if _, exists := item["has_avatar"]; exists {
		t.Fatalf("expected empty avatar_data not to set has_avatar=true, got %+v", item)
	}
	if item["custom_data"] != "short-plain-text" {
		t.Fatalf("expected short non-binary *_data text preserved, got %+v", item["custom_data"])
	}

	// Verify CheckTextFieldLimits catches *_md and *_text suffixes.
	app := bootstrapMirrorTestApp(t)
	col := core.NewBaseCollection("docs")
	col.Fields.Add(
		&core.TextField{Name: "summary_md"},
		&core.TextField{Name: "transcript_text"},
	)
	if err := app.Save(col); err != nil {
		t.Fatalf("save docs: %v", err)
	}
	violations, err := CheckTextFieldLimits(app, TextFieldLintOptions{})
	if err != nil {
		t.Fatalf("CheckTextFieldLimits: %v", err)
	}
	if len(violations) != 2 {
		t.Fatalf("expected 2 violations for summary_md and transcript_text, got %d: %v", len(violations), violations)
	}
}
