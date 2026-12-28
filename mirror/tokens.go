package mirror

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
)

// GenerateIngestToken creates a new revocable write-only ingest token with the
// caller-supplied prefix (for example "app_ing_"), returning the plaintext
// secret (shown once), its short display prefix, and its hex SHA-256 hash for
// persistence. Plaintext tokens must never be persisted or returned in reads.
func GenerateIngestToken(prefix string) (plaintext, displayPrefix, hashHex string, err error) {
	if strings.TrimSpace(prefix) == "" {
		return "", "", "", errors.New("mirror: ingest token prefix is required")
	}
	var raw [24]byte
	if _, err = rand.Read(raw[:]); err != nil {
		return "", "", "", err
	}
	plaintext = prefix + hex.EncodeToString(raw[:])
	displayPrefix = plaintext
	if len(displayPrefix) > len(prefix)+8 {
		displayPrefix = displayPrefix[:len(prefix)+8]
	}
	hashHex = HashIngestToken(plaintext)
	return plaintext, displayPrefix, hashHex, nil
}

// HashIngestToken returns the lowercase hex SHA-256 digest of a raw token.
func HashIngestToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

// VerifyIngestTokenHash compares a presented plaintext token against a stored
// hex SHA-256 hash in constant time.
func VerifyIngestTokenHash(raw, storedHashHex string) bool {
	if strings.TrimSpace(raw) == "" || len(storedHashHex) != 64 {
		return false
	}
	got := HashIngestToken(raw)
	return subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(storedHashHex))) == 1
}
