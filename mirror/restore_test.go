package mirror

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/mattn/go-sqlite3"

	"github.com/pocketcontext-labs/pocketcontext-core/portablebackup"
	"github.com/pocketcontext-labs/pocketcontext-core/sqliteuri"
)

func createTestSQLite(t *testing.T, path string, stmts ...string) {
	t.Helper()
	u := sqliteuri.File(path)
	u.RawQuery = "_journal_mode=WAL&_busy_timeout=5000"
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer db.Close()
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
}

func TestRestorePortableBackupInPlaceRoundTripAndCompatibility(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. Create source DB (older schema: notes table lacks "extra_col")
	srcDB := filepath.Join(tmp, "src.db")
	createTestSQLite(t, srcDB,
		`CREATE TABLE _collections (id TEXT PRIMARY KEY, name TEXT);`,
		`INSERT INTO _collections VALUES ('c1', 'notes');`,
		`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT, password TEXT, tokenKey TEXT, created TEXT);`,
		`INSERT INTO users VALUES ('u1', 'hosted@example.test', 'scrubbed-pw', 'scrubbed-tk', '2026-01-01');`,
		`CREATE TABLE ingest_tokens (id TEXT PRIMARY KEY, label TEXT, token_hash TEXT);`,
		`INSERT INTO ingest_tokens VALUES ('t1', 'hosted-ext', 'secret-hash');`,
		`CREATE TABLE notes (id TEXT PRIMARY KEY, title TEXT, body TEXT);`,
		`INSERT INTO notes VALUES ('n1', 'Hello', 'From hosted backup'), ('n2', 'Second', 'Restored cleanly');`,
	)

	// 2. Pack portable backup archive with ScrubTables
	srcLocal := filepath.Join(tmp, "src-local")
	if err := os.MkdirAll(srcLocal, 0700); err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(tmp, "demo-backup.zip")
	err := portablebackup.Create(ctx, zipPath, portablebackup.CreateOptions{
		App:      "demo",
		Version:  "0.4.0",
		LiveDB:   srcDB,
		LocalDir: srcLocal,
		TempDir:  tmp,
		SanitizeDB: func(ctx context.Context, dbPath string) error {
			return ScrubTables(ctx, dbPath, "ingest_tokens")
		},
	})
	if err != nil {
		t.Fatalf("Create portable backup: %v", err)
	}

	// 3. Create target DB (newer schema: notes has extra_col, plus active local user & token)
	dstDB := filepath.Join(tmp, "dst.db")
	createTestSQLite(t, dstDB,
		`CREATE TABLE _collections (id TEXT PRIMARY KEY, name TEXT);`,
		`INSERT INTO _collections VALUES ('c1', 'notes');`,
		`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT, password TEXT, tokenKey TEXT, created TEXT);`,
		`INSERT INTO users VALUES ('u1', 'account@local.invalid', 'local-pw-hash', 'local-tk', '2026-01-01');`,
		`CREATE TABLE ingest_tokens (id TEXT PRIMARY KEY, label TEXT, token_hash TEXT);`,
		`INSERT INTO ingest_tokens VALUES ('local-tok', 'Local Chrome', 'local-hash');`,
		`CREATE TABLE notes (id TEXT PRIMARY KEY, title TEXT, body TEXT, extra_col TEXT DEFAULT '');`,
		`INSERT INTO notes VALUES ('stale', 'Old', 'Should be replaced', 'x');`,
	)

	// 4. Reject mismatched app archive cleanly
	if _, err := RestorePortableBackupInPlace(ctx, RestoreInPlaceOptions{
		ExpectedApp:  "otherapp",
		ArchivePath:  zipPath,
		TargetDBPath: dstDB,
		TempDir:      tmp,
	}); err == nil {
		t.Fatalf("expected error restoring demo archive into otherapp")
	}

	// 5. Restore cleanly into target DB
	res, err := RestorePortableBackupInPlace(ctx, RestoreInPlaceOptions{
		ExpectedApp:    "demo",
		ArchivePath:    zipPath,
		TargetDBPath:   dstDB,
		TempDir:        tmp,
		PreserveTables: []string{"ingest_tokens"},
	})
	if err != nil {
		t.Fatalf("RestorePortableBackupInPlace: %v", err)
	}
	if res.App != "demo" || res.TotalRows != 2 || res.Tables["notes"] != 2 {
		t.Fatalf("unexpected restore result: %+v", res)
	}

	// 6. Verify domain data restored, stale row removed, users & ingest_tokens preserved
	dstURI := sqliteuri.File(dstDB)
	db, err := sql.Open("sqlite3", dstURI.String())
	if err != nil {
		t.Fatalf("open dstDB: %v", err)
	}
	defer db.Close()

	var noteCount int
	if err := db.QueryRow("SELECT count(*) FROM notes").Scan(&noteCount); err != nil || noteCount != 2 {
		t.Fatalf("expected 2 restored notes, got %d (err=%v)", noteCount, err)
	}
	var email, pw string
	if err := db.QueryRow("SELECT email, password FROM users LIMIT 1").Scan(&email, &pw); err != nil || email != "account@local.invalid" || pw != "local-pw-hash" {
		t.Fatalf("expected local user preserved, got email=%q pw=%q err=%v", email, pw, err)
	}
	var tokLabel string
	if err := db.QueryRow("SELECT label FROM ingest_tokens LIMIT 1").Scan(&tokLabel); err != nil || tokLabel != "Local Chrome" {
		t.Fatalf("expected local ingest token preserved, got %q (err=%v)", tokLabel, err)
	}

	// 7. Verify PreserveLocalUserAuth works for offline CLI restore (including re-enabling passwordAuth)
	cliRestored := filepath.Join(tmp, "cli-restored.db")
	createTestSQLite(t, cliRestored,
		`CREATE TABLE _collections (id TEXT PRIMARY KEY, name TEXT, options TEXT);`,
		`INSERT INTO _collections VALUES ('ucol', 'users', '{"passwordAuth":{"enabled":false,"identityFields":["email"]}}');`,
		`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT, password TEXT, tokenKey TEXT, created TEXT);`,
		`INSERT INTO users VALUES ('u1', 'hosted@example.test', 'scrubbed-pw', 'scrubbed-tk', '2026-01-01');`,
	)
	if err := PreserveLocalUserAuth(ctx, dstDB, cliRestored, "account@local.invalid"); err != nil {
		t.Fatalf("PreserveLocalUserAuth: %v", err)
	}
	cliURI := sqliteuri.File(cliRestored)
	db2, err := sql.Open("sqlite3", cliURI.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if err := db2.QueryRow("SELECT email, password FROM users LIMIT 1").Scan(&email, &pw); err != nil || email != "account@local.invalid" || pw != "local-pw-hash" {
		t.Fatalf("expected PreserveLocalUserAuth to keep local password hash, got email=%q pw=%q err=%v", email, pw, err)
	}
	var pwEnabled int
	if err := db2.QueryRow("SELECT json_extract(options, '$.passwordAuth.enabled') FROM _collections WHERE name='users'").Scan(&pwEnabled); err != nil || pwEnabled != 1 {
		t.Fatalf("expected PreserveLocalUserAuth to re-enable passwordAuth, got %d (err=%v)", pwEnabled, err)
	}
}
