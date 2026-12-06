package portablebackup

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pocketcontext-labs/pocketcontext-core/sqliteuri"
)

func createTestSQLite(t *testing.T, path string) {
	t.Helper()
	u := sqliteuri.File(path)
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range []string{
		"PRAGMA journal_mode=WAL",
		"CREATE TABLE items (id TEXT PRIMARY KEY, body TEXT NOT NULL)",
		"INSERT INTO items VALUES ('a1', 'hello world')",
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCreateAndExtractRoundTrip(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "project")
	if err := os.MkdirAll(filepath.Join(local, "storage", "col1", "rec1"), 0700); err != nil {
		t.Fatal(err)
	}
	liveDB := filepath.Join(dir, "live.db")
	createTestSQLite(t, liveDB)
	if err := os.WriteFile(filepath.Join(local, "storage", "col1", "rec1", "photo.bin"), []byte("binary-payload"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "notes.txt"), []byte("plain-text"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "runtime.lock"), []byte("skip-me"), 0600); err != nil {
		t.Fatal(err)
	}
	extraKey := filepath.Join(dir, "webhook.key")
	if err := os.WriteFile(extraKey, []byte("secret-key-bytes"), 0600); err != nil {
		t.Fatal(err)
	}

	zipPath := filepath.Join(dir, "out.zip")
	fixedTime := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	err := Create(context.Background(), zipPath, CreateOptions{
		App:      "sample",
		Version:  "1.2.3",
		LiveDB:   liveDB,
		LocalDir: local,
		ExtraLocal: []ExtraFile{
			{ZipPath: "private/webhook.key", SourcePath: extraKey},
		},
		S3: []S3Entry{
			{
				RelPath:   "files/abc123",
				StoreOnly: true,
				Open: func(context.Context) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader("s3-object-bytes")), nil
				},
			},
		},
		Now: func() time.Time { return fixedTime },
	})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Verify compression methods: SQLite & manifest use Deflate, storage/ & s3/ use Store.
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	methods := map[string]uint16{}
	for _, f := range zr.File {
		methods[f.Name] = f.Method
	}
	zr.Close()
	if methods["manifest.json"] != zip.Deflate || methods["local/data.db"] != zip.Deflate {
		t.Fatalf("expected Deflate for manifest/db, got %v", methods)
	}
	if methods["local/storage/col1/rec1/photo.bin"] != zip.Store || methods["s3/files/abc123"] != zip.Store {
		t.Fatalf("expected Store for storage/s3, got %v", methods)
	}
	if _, ok := methods["local/runtime.lock"]; ok {
		t.Fatal("runtime.lock should be excluded")
	}

	m, err := ReadManifest(zipPath)
	if err != nil || m.Format != FormatV1 || m.App != "sample" || m.Version != "1.2.3" {
		t.Fatalf("ReadManifest = %+v, %v", m, err)
	}

	extractDir := filepath.Join(dir, "extracted")
	ext, err := ExtractAndValidate(context.Background(), zipPath, extractDir, ExtractOptions{
		ExpectedApp: "sample",
	})
	if err != nil {
		t.Fatalf("ExtractAndValidate failed: %v", err)
	}
	gotKey, err := os.ReadFile(filepath.Join(ext.LocalDir, "private", "webhook.key"))
	if err != nil || string(gotKey) != "secret-key-bytes" {
		t.Fatalf("extra local file mismatch: %q %v", gotKey, err)
	}
	gotS3, err := os.ReadFile(filepath.Join(ext.S3Dir, "files", "abc123"))
	if err != nil || string(gotS3) != "s3-object-bytes" {
		t.Fatalf("s3 file mismatch: %q %v", gotS3, err)
	}

	u := sqliteuri.File(ext.DBPath)
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var body string
	if err := db.QueryRow("SELECT body FROM items WHERE id='a1'").Scan(&body); err != nil || body != "hello world" {
		t.Fatalf("restored DB query = %q, %v", body, err)
	}
}

func TestExtractRejectsUnsafeAndOversizedArchives(t *testing.T) {
	dir := t.TempDir()

	// 1. Zip-slip rejection.
	badZip := filepath.Join(dir, "slip.zip")
	f, err := os.Create(badZip)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("manifest.json")
	_, _ = w.Write([]byte(`{"format":"drop-backup/v1","app":"sample","created_at":"2026-12-04T08:00:00Z"}`))
	w2, _ := zw.Create("local/../escape.txt")
	_, _ = w2.Write([]byte("nope"))
	_ = zw.Close()
	_ = f.Close()
	if _, err := ExtractAndValidate(context.Background(), badZip, filepath.Join(dir, "out1"), ExtractOptions{ExpectedApp: "sample"}); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("expected ErrInvalidArchive for zip-slip, got %v", err)
	}

	// 2. Zip bomb / decompressed size ceiling rejection.
	bombZip := filepath.Join(dir, "bomb.zip")
	f, err = os.Create(bombZip)
	if err != nil {
		t.Fatal(err)
	}
	zw = zip.NewWriter(f)
	w, _ = zw.Create("manifest.json")
	_, _ = w.Write([]byte(`{"format":"drop-backup/v1","app":"sample","created_at":"2026-12-04T08:00:00Z"}`))
	w2, _ = zw.Create("local/zeros.txt")
	_, _ = w2.Write(bytes.Repeat([]byte("A"), 64*1024))
	_ = zw.Close()
	_ = f.Close()
	if _, err := ExtractAndValidate(context.Background(), bombZip, filepath.Join(dir, "out2"), ExtractOptions{ExpectedApp: "sample", MaxBytes: 1024}); !errors.Is(err, ErrArchiveTooLarge) {
		t.Fatalf("expected ErrArchiveTooLarge for zip bomb, got %v", err)
	}

	// 3. Wrong app rejection.
	liveDB := filepath.Join(dir, "live.db")
	createTestSQLite(t, liveDB)
	appZip := filepath.Join(dir, "app.zip")
	if err := Create(context.Background(), appZip, CreateOptions{App: "other", LiveDB: liveDB}); err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractAndValidate(context.Background(), appZip, filepath.Join(dir, "out3"), ExtractOptions{ExpectedApp: "sample"}); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("expected ErrInvalidArchive for wrong app, got %v", err)
	}

	// 4. SQLite WAL sidecar rejection.
	walZip := filepath.Join(dir, "wal.zip")
	f, err = os.Create(walZip)
	if err != nil {
		t.Fatal(err)
	}
	zw = zip.NewWriter(f)
	w, _ = zw.Create("manifest.json")
	_, _ = w.Write([]byte(`{"format":"drop-backup/v1","app":"sample","created_at":"2026-12-04T08:00:00Z"}`))
	w2, _ = zw.Create("local/data.db-wal")
	_, _ = w2.Write([]byte("wal-bytes"))
	_ = zw.Close()
	_ = f.Close()
	if _, err := ExtractAndValidate(context.Background(), walZip, filepath.Join(dir, "out4"), ExtractOptions{ExpectedApp: "sample"}); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("expected ErrInvalidArchive for sqlite wal sidecar, got %v", err)
	}

	// 5. Entry count (inode bomb) rejection.
	manyZip := filepath.Join(dir, "many.zip")
	f, err = os.Create(manyZip)
	if err != nil {
		t.Fatal(err)
	}
	zw = zip.NewWriter(f)
	w, _ = zw.Create("manifest.json")
	_, _ = w.Write([]byte(`{"format":"drop-backup/v1","app":"sample","created_at":"2026-12-04T08:00:00Z"}`))
	for i := range 20 {
		ew, _ := zw.Create(filepath.ToSlash(filepath.Join("local", "f", string(rune('a'+i)))))
		_, _ = ew.Write(nil)
	}
	_ = zw.Close()
	_ = f.Close()
	if _, err := ExtractAndValidate(context.Background(), manyZip, filepath.Join(dir, "out5"), ExtractOptions{ExpectedApp: "sample", MaxEntries: 10}); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("expected ErrInvalidArchive for too many entries, got %v", err)
	}

	// 6. ValidateSafeSQLiteSchema rejects triggers, views, and virtual tables.
	trigDB := filepath.Join(dir, "trig.db")
	createTestSQLite(t, trigDB)
	db, err := sql.Open("sqlite3", trigDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TRIGGER evil AFTER INSERT ON items BEGIN SELECT 1; END`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if err := ValidateSafeSQLiteSchema(context.Background(), trigDB, SafeSchemaOptions{}); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("expected ErrInvalidArchive for unexpected trigger, got %v", err)
	}
}

func TestScrubPocketBaseAuthSnapshot(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "pb.db")
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`CREATE TABLE users (id TEXT PRIMARY KEY, tokenKey TEXT)`,
		`INSERT INTO users VALUES ('u1', 'live-token-key')`,
		`CREATE TABLE _otps (id TEXT PRIMARY KEY)`,
		`INSERT INTO _otps VALUES ('otp1')`,
		`CREATE TABLE _authOrigins (id TEXT PRIMARY KEY)`,
		`INSERT INTO _authOrigins VALUES ('ao1')`,
		`CREATE TABLE _collections (id TEXT PRIMARY KEY, type TEXT, options TEXT)`,
		`INSERT INTO _collections VALUES ('c1', 'auth', '{"authToken":{"secret":"live-auth-secret"},"fileToken":{"secret":"live-file-secret"}}')`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()

	if err := ScrubPocketBaseAuthSnapshot(context.Background(), dbPath); err != nil {
		t.Fatal(err)
	}

	db, err = sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var tk, opts string
	var otps, origins int
	_ = db.QueryRow(`SELECT tokenKey FROM users WHERE id='u1'`).Scan(&tk)
	_ = db.QueryRow(`SELECT count(*) FROM _otps`).Scan(&otps)
	_ = db.QueryRow(`SELECT count(*) FROM _authOrigins`).Scan(&origins)
	_ = db.QueryRow(`SELECT options FROM _collections WHERE id='c1'`).Scan(&opts)
	if tk == "live-token-key" || len(tk) < 32 {
		t.Fatalf("expected rotated tokenKey, got %q", tk)
	}
	if otps != 0 || origins != 0 {
		t.Fatalf("expected cleared _otps/%d and _authOrigins/%d", otps, origins)
	}
	if strings.Contains(opts, "live-auth-secret") || strings.Contains(opts, "live-file-secret") {
		t.Fatalf("expected rotated collection secrets, got %s", opts)
	}
}
