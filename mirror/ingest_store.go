package mirror

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// DefaultTouchInterval is the minimum interval between persisting last_used_at
// writes on an authenticated ingest token during write requests.
const DefaultTouchInterval = 1 * time.Hour

// IngestTokenMeta is the public metadata for a revocable write-only ingest
// token. It never includes the plaintext secret or stored SHA-256 hash.
type IngestTokenMeta struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	TokenPrefix string `json:"token_prefix"`
	LastUsedAt  string `json:"last_used_at"`
	RevokedAt   string `json:"revoked_at"`
	Created     string `json:"created"`
	Active      bool   `json:"active"`
}

// TokenCreateResult is the canonical JSON payload returned once when a new
// write-only ingest token is minted. Callers and UI clients rely on this exact
// { token, secret } shape.
type TokenCreateResult struct {
	Token  IngestTokenMeta `json:"token"`
	Secret string          `json:"secret"`
}

// IngestTokenStoreConfig configures an IngestTokenStore. Every product-owned
// name (Collection and Prefix) is required and never defaulted.
type IngestTokenStoreConfig struct {
	Collection    string
	Prefix        string
	DefaultLabel  string
	TouchInterval time.Duration
	Now           func() time.Time
}

// IngestTokenStore manages revocable SHA-256 hashed write-only ingest tokens
// stored in a PocketBase collection, separating read-only authentication (zero
// SQLite writes) from write-path authentication (throttled last_used_at).
type IngestTokenStore struct {
	collection    string
	prefix        string
	defaultLabel  string
	touchInterval time.Duration
	now           func() time.Time
}

// NewIngestTokenStore validates cfg and returns an IngestTokenStore.
func NewIngestTokenStore(cfg IngestTokenStoreConfig) (*IngestTokenStore, error) {
	col := strings.TrimSpace(cfg.Collection)
	if col == "" {
		return nil, errors.New("mirror: IngestTokenStoreConfig.Collection is required")
	}
	prefix := strings.TrimSpace(cfg.Prefix)
	if prefix == "" {
		return nil, errors.New("mirror: IngestTokenStoreConfig.Prefix is required")
	}
	defaultLabel := strings.TrimSpace(cfg.DefaultLabel)
	if defaultLabel == "" {
		defaultLabel = "Browser Extension"
	}
	interval := cfg.TouchInterval
	if interval <= 0 {
		interval = DefaultTouchInterval
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &IngestTokenStore{
		collection:    col,
		prefix:        prefix,
		defaultLabel:  defaultLabel,
		touchInterval: interval,
		now:           nowFn,
	}, nil
}

// Create generates and persists a new write-only ingest token, returning its
// metadata alongside the one-time plaintext secret.
func (s *IngestTokenStore) Create(app core.App, label string) (TokenCreateResult, error) {
	if app == nil {
		return TokenCreateResult{}, errors.New("mirror: app is required")
	}
	cleanLabel := sanitizeStoreText(label, 120)
	if cleanLabel == "" {
		cleanLabel = s.defaultLabel
	}
	secret, displayPrefix, hashHex, err := GenerateIngestToken(s.prefix)
	if err != nil {
		return TokenCreateResult{}, fmt.Errorf("generate ingest token: %w", err)
	}
	col, err := app.FindCollectionByNameOrId(s.collection)
	if err != nil {
		return TokenCreateResult{}, err
	}
	rec := core.NewRecord(col)
	rec.Set("label", cleanLabel)
	rec.Set("token_prefix", displayPrefix)
	rec.Set("token_hash", hashHex)
	rec.Set("last_used_at", "")
	rec.Set("revoked_at", "")
	if err := app.Save(rec); err != nil {
		return TokenCreateResult{}, err
	}
	return TokenCreateResult{
		Token:  recordToTokenMeta(rec),
		Secret: secret,
	}, nil
}

// List returns public metadata for all ingest tokens ordered newest first.
func (s *IngestTokenStore) List(app core.App) ([]IngestTokenMeta, error) {
	if app == nil {
		return nil, errors.New("mirror: app is required")
	}
	records, err := app.FindAllRecords(s.collection)
	if err != nil {
		return nil, err
	}
	out := make([]IngestTokenMeta, 0, len(records))
	for _, r := range records {
		out = append(out, recordToTokenMeta(r))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Created > out[j].Created
	})
	return out, nil
}

// Revoke marks an existing ingest token as revoked (idempotent).
func (s *IngestTokenStore) Revoke(app core.App, id string) (IngestTokenMeta, error) {
	if app == nil {
		return IngestTokenMeta{}, errors.New("mirror: app is required")
	}
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return IngestTokenMeta{}, errors.New("token id is required")
	}
	rec, err := app.FindRecordById(s.collection, cleanID)
	if err != nil {
		return IngestTokenMeta{}, errors.New("ingest token not found")
	}
	if strings.TrimSpace(rec.GetString("revoked_at")) == "" {
		rec.Set("revoked_at", s.now().UTC().Format(time.RFC3339))
		if err := app.Save(rec); err != nil {
			return IngestTokenMeta{}, err
		}
	}
	return recordToTokenMeta(rec), nil
}

// AuthenticateWrite verifies a raw ingest token and updates last_used_at at
// most once per TouchInterval. Use this on POST ingest endpoints.
func (s *IngestTokenStore) AuthenticateWrite(app core.App, raw string) (*core.Record, error) {
	return s.authenticate(app, raw, true)
}

// AuthenticateReadOnly verifies a raw ingest token without writing to SQLite.
// Use this on GET/HEAD endpoints (such as /api/ingest/ping) so read-only polls
// never trigger WAL writes or database replication activity.
func (s *IngestTokenStore) AuthenticateReadOnly(app core.App, raw string) (*core.Record, error) {
	return s.authenticate(app, raw, false)
}

func (s *IngestTokenStore) authenticate(app core.App, raw string, touch bool) (*core.Record, error) {
	if app == nil {
		return nil, errors.New("invalid ingest token")
	}
	clean := strings.TrimSpace(raw)
	if !strings.HasPrefix(clean, s.prefix) || len(clean) < len(s.prefix)+16 {
		return nil, errors.New("invalid ingest token")
	}
	hash := HashIngestToken(clean)
	rec, err := app.FindFirstRecordByFilter(s.collection, "token_hash = {:hash}", dbx.Params{"hash": hash})
	if err != nil || rec == nil {
		return nil, errors.New("invalid ingest token")
	}
	if !VerifyIngestTokenHash(clean, rec.GetString("token_hash")) {
		return nil, errors.New("invalid ingest token")
	}
	if strings.TrimSpace(rec.GetString("revoked_at")) != "" {
		return nil, errors.New("ingest token revoked")
	}
	if touch {
		nowTime := s.now().UTC()
		lastUsed := strings.TrimSpace(rec.GetString("last_used_at"))
		shouldTouch := lastUsed == ""
		if !shouldTouch {
			if parsed, err := time.Parse(time.RFC3339, lastUsed); err != nil || nowTime.Sub(parsed) >= s.touchInterval {
				shouldTouch = true
			}
		}
		if shouldTouch {
			rec.Set("last_used_at", nowTime.Format(time.RFC3339))
			_ = app.Save(rec)
		}
	}
	return rec, nil
}

func recordToTokenMeta(r *core.Record) IngestTokenMeta {
	revoked := strings.TrimSpace(r.GetString("revoked_at"))
	return IngestTokenMeta{
		ID:          r.Id,
		Label:       r.GetString("label"),
		TokenPrefix: r.GetString("token_prefix"),
		LastUsedAt:  r.GetString("last_used_at"),
		RevokedAt:   revoked,
		Created:     r.GetString("created"),
		Active:      revoked == "",
	}
}

func sanitizeStoreText(raw string, maxLen int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		if ch >= 0x20 && ch <= 0x7e {
			b.WriteByte(ch)
		}
	}
	out := strings.TrimSpace(b.String())
	if maxLen > 0 && len(out) > maxLen {
		out = strings.TrimSpace(out[:maxLen])
	}
	return out
}
