package mirror

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ExtensionVersionHeader is the standard HTTP header sent by browser extensions
// to advertise their installed manifest version.
const ExtensionVersionHeader = "X-Extension-Version"

var strictSemverPattern = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)$`)

// ExtensionClientStatus captures the last-observed browser extension version
// persisted inside a mirror application's settings collection.
type ExtensionClientStatus struct {
	Version    string `json:"version"`
	SeenAt     string `json:"seen_at"`
	TokenLabel string `json:"token_label,omitempty"`
}

// ExtensionStatusStoreConfig configures an ExtensionStatusStore.
// SettingsCollection and SettingKey are required and never defaulted.
type ExtensionStatusStoreConfig struct {
	SettingsCollection string
	SettingKey         string
	ThrottleInterval   time.Duration
	MaxVersionLen      int
	MaxLabelLen        int
	Now                func() time.Time
}

// ExtensionStatusStore persists last-seen browser extension versions while
// preventing redundant SQLite writes on read-only health checks.
type ExtensionStatusStore struct {
	settingsCollection string
	settingKey         string
	throttleInterval   time.Duration
	maxVersionLen      int
	maxLabelLen        int
	now                func() time.Time
}

// NewExtensionStatusStore validates cfg and returns an ExtensionStatusStore.
func NewExtensionStatusStore(cfg ExtensionStatusStoreConfig) (*ExtensionStatusStore, error) {
	col := strings.TrimSpace(cfg.SettingsCollection)
	if col == "" {
		return nil, errors.New("mirror: ExtensionStatusStoreConfig.SettingsCollection is required")
	}
	key := strings.TrimSpace(cfg.SettingKey)
	if key == "" {
		return nil, errors.New("mirror: ExtensionStatusStoreConfig.SettingKey is required")
	}
	interval := cfg.ThrottleInterval
	if interval <= 0 {
		interval = DefaultTouchInterval
	}
	maxVer := cfg.MaxVersionLen
	if maxVer <= 0 {
		maxVer = 40
	}
	maxLabel := cfg.MaxLabelLen
	if maxLabel <= 0 {
		maxLabel = 120
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &ExtensionStatusStore{
		settingsCollection: col,
		settingKey:         key,
		throttleInterval:   interval,
		maxVersionLen:      maxVer,
		maxLabelLen:        maxLabel,
		now:                nowFn,
	}, nil
}

// Load returns the stored ExtensionClientStatus and its backing record if present.
func (s *ExtensionStatusStore) Load(app core.App) (ExtensionClientStatus, *core.Record) {
	if app == nil {
		return ExtensionClientStatus{}, nil
	}
	rec, err := app.FindFirstRecordByFilter(s.settingsCollection, "key = {:key}", dbx.Params{"key": s.settingKey})
	if err != nil || rec == nil {
		return ExtensionClientStatus{}, nil
	}
	var status ExtensionClientStatus
	if raw := strings.TrimSpace(rec.GetString("value_json")); raw != "" {
		_ = json.Unmarshal([]byte(raw), &status)
	}
	return status, rec
}

// RecordWrite persists the observed extension version on write paths, throttled
// to ThrottleInterval unless the version changed.
func (s *ExtensionStatusStore) RecordWrite(app core.App, version, tokenLabel string) bool {
	return s.record(app, version, tokenLabel, false)
}

// RecordReadOnly persists the observed extension version ONLY when no version
// has been recorded yet or when the version string changed. Repeated GET/HEAD
// health checks with the same version perform zero SQLite writes.
func (s *ExtensionStatusStore) RecordReadOnly(app core.App, version, tokenLabel string) bool {
	return s.record(app, version, tokenLabel, true)
}

func (s *ExtensionStatusStore) record(app core.App, version, tokenLabel string, readOnly bool) bool {
	if app == nil {
		return false
	}
	cleanVersion := sanitizeStoreText(version, s.maxVersionLen)
	if cleanVersion == "" {
		return false
	}
	cleanLabel := sanitizeStoreText(tokenLabel, s.maxLabelLen)
	now := s.now().UTC()

	existing, rec := s.Load(app)
	if rec != nil && existing.Version == cleanVersion {
		if readOnly {
			return false
		}
		if existing.SeenAt != "" {
			if seenAt, err := time.Parse(time.RFC3339, existing.SeenAt); err == nil {
				if now.Sub(seenAt) < s.throttleInterval {
					return false
				}
			}
		}
	}

	payload, err := json.Marshal(ExtensionClientStatus{
		Version:    cleanVersion,
		SeenAt:     now.Format(time.RFC3339),
		TokenLabel: cleanLabel,
	})
	if err != nil {
		return false
	}

	if rec == nil {
		col, err := app.FindCollectionByNameOrId(s.settingsCollection)
		if err != nil || col == nil {
			return false
		}
		rec = core.NewRecord(col)
		rec.Set("key", s.settingKey)
	}
	rec.Set("value_json", string(payload))
	return app.Save(rec) == nil
}

// ParseStrictSemver parses a strict "X.Y.Z" or "vX.Y.Z" version string.
func ParseStrictSemver(raw string) ([3]int, string, bool) {
	m := strictSemverPattern.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return [3]int{}, "", false
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return [3]int{}, "", false
	}
	return [3]int{maj, min, pat}, fmt.Sprintf("%d.%d.%d", maj, min, pat), true
}

// CompareStrictSemver compares two strict semver strings (-1, 0, +1).
func CompareStrictSemver(a, b string) (int, bool) {
	va, _, okA := ParseStrictSemver(a)
	vb, _, okB := ParseStrictSemver(b)
	if !okA || !okB {
		return 0, false
	}
	for i := 0; i < 3; i++ {
		if va[i] < vb[i] {
			return -1, true
		}
		if va[i] > vb[i] {
			return 1, true
		}
	}
	return 0, true
}

// IsExtensionUpdateAvailable reports whether lastSeenVersion is strictly older
// than appVersion when both are valid strict semver strings.
func IsExtensionUpdateAvailable(lastSeenVersion, appVersion string) bool {
	cmp, ok := CompareStrictSemver(lastSeenVersion, appVersion)
	return ok && cmp < 0
}
