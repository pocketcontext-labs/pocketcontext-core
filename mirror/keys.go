package mirror

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// RecordID derives a deterministic 15-character lowercase PocketBase record ID
// from collection and naturalKey.
//
// Because PocketBase SQLite UNIQUE indexes on text fields use COLLATE NOCASE
// by default, naturalKey is folded to lowercase before hashing so that two
// keys differing only in ASCII case always resolve to the same record ID
// instead of colliding with a SQLITE_CONSTRAINT unique violation on insert.
func RecordID(collection, naturalKey string) string {
	norm := strings.ToLower(strings.TrimSpace(naturalKey))
	sum := sha256.Sum256([]byte(collection + "\x00" + norm))
	return hex.EncodeToString(sum[:])[:15]
}

// CanonicalKey trims whitespace and folds a natural key to lowercase so it
// matches RecordID and SQLite COLLATE NOCASE unique indexes consistently.
// Store case-sensitive upstream identifiers (such as opaque external IDs or
// URL slugs) in a dedicated display/external column alongside natural_key.
func CanonicalKey(prefix, raw string) string {
	cleaned := strings.ToLower(strings.TrimSpace(raw))
	if cleaned == "" {
		return ""
	}
	if prefix == "" {
		return cleaned
	}
	return fmt.Sprintf("%s:%s", strings.ToLower(strings.TrimSpace(prefix)), cleaned)
}
