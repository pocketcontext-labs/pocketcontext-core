// Package portablebackup implements a PocketBase-style portable ZIP backup and
// restore format (manifest.json + local/ + s3/) shared across applications.
package portablebackup

import (
	"archive/zip"
	"compress/flate"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"github.com/pocketcontext-labs/pocketcontext-core/sqliteuri"
)

const (
	// FormatV1 identifies the portable backup archive format (manifest.json + local/ + s3/).
	FormatV1 = "drop-backup/v1"
	// DefaultMaxBytes caps archive size at 5 GiB when callers do not specify a smaller limit.
	DefaultMaxBytes int64 = 5 << 30
	// DefaultMaxEntries caps ZIP file entry count to prevent inode exhaustion bombs.
	DefaultMaxEntries int = 50000
	maxManifestSize   int64 = 1 << 20
)

var (
	// ErrArchiveTooLarge reports a backup or restore archive exceeding the configured byte ceiling.
	ErrArchiveTooLarge = errors.New("portable backup exceeds size limit")
	// ErrInvalidArchive reports a malformed, unsafe, or incompatible archive.
	ErrInvalidArchive = errors.New("invalid portable backup archive")
)

// Manifest describes a portable backup archive.
type Manifest struct {
	Format    string `json:"format"`
	App       string `json:"app"`
	Version   string `json:"version,omitempty"`
	CreatedAt string `json:"created_at"`
}

// ExtraFile places an additional local file (for example a private key stored
// outside LocalDir) under local/<ZipPath>.
type ExtraFile struct {
	ZipPath    string
	SourcePath string
	StoreOnly  bool
}

// S3Entry streams one application-owned S3 object into s3/<RelPath>.
type S3Entry struct {
	RelPath   string
	Open      func(context.Context) (io.ReadCloser, error)
	StoreOnly bool
}

// CreateOptions configures portable backup creation.
type CreateOptions struct {
	App                string
	Version            string
	LiveDB             string
	LocalDir           string
	ExcludeLocal       []string
	StoreLocalPrefixes []string
	ExtraLocal         []ExtraFile
	S3                 []S3Entry
	MaxBytes           int64
	TempDir            string
	Now                func() time.Time
	// SanitizeDB, if set, runs on the standalone snapshot DB before archiving
	// (e.g. to scrub live credentials and ephemeral auth state).
	SanitizeDB func(ctx context.Context, dbPath string) error
}

// ExtractOptions configures portable backup extraction and validation.
type ExtractOptions struct {
	ExpectedApp string
	MaxBytes    int64
	MaxEntries  int
	ValidateDB  func(dbPath string) error
}

// Extracted describes a validated extracted archive in destDir.
type Extracted struct {
	Manifest Manifest
	Dir      string
	LocalDir string
	S3Dir    string
	DBPath   string
}

type limitedWriter struct {
	dst       io.Writer
	remaining int64
}

func (w *limitedWriter) Write(b []byte) (int, error) {
	if int64(len(b)) > w.remaining {
		return 0, ErrArchiveTooLarge
	}
	n, err := w.dst.Write(b)
	w.remaining -= int64(n)
	return n, err
}

func safeRelPath(raw string) bool {
	if raw == "" || strings.HasPrefix(raw, "/") || strings.Contains(raw, "\\") || strings.ContainsRune(raw, 0) {
		return false
	}
	cleaned := path.Clean(raw)
	if cleaned != raw || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return false
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func defaultExcludedLocal(rel string) bool {
	base := path.Base(rel)
	if base == "data.db" || strings.HasSuffix(base, ".db-wal") || strings.HasSuffix(base, ".db-shm") ||
		strings.HasSuffix(base, ".lock") || strings.HasSuffix(base, ".log") || strings.HasSuffix(base, ".lease") ||
		base == "local.key" || base == "server.json" || base == "server.pid" {
		return true
	}
	return false
}

func matchesPrefix(rel string, prefixes []string) bool {
	for _, raw := range prefixes {
		p := strings.Trim(path.Clean(raw), "/")
		if p == "" || p == "." {
			continue
		}
		if rel == p || strings.HasPrefix(rel, p+"/") {
			return true
		}
	}
	return false
}

// SnapshotSQLite creates a consistent standalone SQLite copy via VACUUM INTO.
func SnapshotSQLite(ctx context.Context, sourceDB, destDB string) error {
	if sourceDB == "" || destDB == "" {
		return errors.New("source and destination database paths are required")
	}
	u := sqliteuri.File(sourceDB)
	u.RawQuery = "_busy_timeout=5000"
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", destDB); err != nil {
		return fmt.Errorf("snapshot database: %w", err)
	}
	return nil
}

// CheckSQLiteIntegrity opens a database read-only with trusted_schema=OFF and
// verifies PRAGMA integrity_check.
func CheckSQLiteIntegrity(ctx context.Context, dbPath string) error {
	u := sqliteuri.File(dbPath)
	u.RawQuery = "mode=ro&_busy_timeout=5000"
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("sqlite integrity check: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA trusted_schema = OFF"); err != nil {
		return fmt.Errorf("sqlite integrity check: %w", err)
	}
	var result string
	if err := conn.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil {
		return fmt.Errorf("sqlite integrity check: %w", err)
	}
	if result != "ok" {
		return fmt.Errorf("sqlite integrity check failed: %s", result)
	}
	return nil
}

// SafeSchemaOptions configures ValidateSafeSQLiteSchema.
type SafeSchemaOptions struct {
	// AllowedTriggerDDL maps exact trigger name to its exact permitted SQL DDL.
	// Any trigger not matching both name and exact DDL is rejected.
	AllowedTriggerDDL map[string]string
}

// ValidateSafeSQLiteSchema inspects sqlite_schema with trusted_schema=OFF and
// rejects views, virtual tables, and unapproved triggers from untrusted backups.
func ValidateSafeSQLiteSchema(ctx context.Context, dbPath string, opts SafeSchemaOptions) error {
	u := sqliteuri.File(dbPath)
	u.RawQuery = "mode=ro&_busy_timeout=5000"
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA trusted_schema = OFF"); err != nil {
		return err
	}
	rows, err := conn.QueryContext(ctx, "SELECT type, name, coalesce(sql, '') FROM sqlite_schema")
	if err != nil {
		return fmt.Errorf("%w: inspect sqlite_schema: %v", ErrInvalidArchive, err)
	}
	defer rows.Close()
	for rows.Next() {
		var kind, name, ddl string
		if err := rows.Scan(&kind, &name, &ddl); err != nil {
			return fmt.Errorf("%w: scan sqlite_schema: %v", ErrInvalidArchive, err)
		}
		switch kind {
		case "table":
			norm := strings.ToUpper(strings.Join(strings.Fields(ddl), " "))
			if strings.HasPrefix(norm, "CREATE VIRTUAL TABLE") {
				return fmt.Errorf("%w: virtual table %q is not allowed", ErrInvalidArchive, name)
			}
		case "index":
			// Indexes on normal tables are permitted.
		case "trigger":
			want, ok := opts.AllowedTriggerDDL[name]
			if !ok || strings.TrimSpace(ddl) != strings.TrimSpace(want) {
				return fmt.Errorf("%w: unexpected trigger %q", ErrInvalidArchive, name)
			}
		default:
			return fmt.Errorf("%w: unsupported schema object %s %q", ErrInvalidArchive, kind, name)
		}
	}
	return rows.Err()
}

// ScrubPocketBaseAuthSnapshot rotates PocketBase auth/file signing secrets and
// record token keys inside an exported snapshot database and clears transient
// OTP and auth-origin rows so a copied archive cannot forge tokens against a
// running source instance.
func ScrubPocketBaseAuthSnapshot(ctx context.Context, dbPath string) error {
	u := sqliteuri.File(dbPath)
	u.RawQuery = "_busy_timeout=5000"
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA trusted_schema = OFF"); err != nil {
		return err
	}
	hasTable := func(name string) bool {
		var found string
		err := conn.QueryRowContext(ctx, "SELECT name FROM sqlite_schema WHERE type='table' AND name=?", name).Scan(&found)
		return err == nil && found == name
	}
	randomToken := func() (string, error) {
		var b [25]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		return hex.EncodeToString(b[:]), nil
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, table := range []string{"users", "_superusers"} {
		if !hasTable(table) {
			continue
		}
		rows, err := tx.QueryContext(ctx, "SELECT id FROM "+table)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, id := range ids {
			tok, err := randomToken()
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "UPDATE "+table+" SET tokenKey = ? WHERE id = ?", tok, id); err != nil {
				return err
			}
		}
	}
	for _, table := range []string{"_otps", "_authOrigins"} {
		if hasTable(table) {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+table); err != nil {
				return err
			}
		}
	}
	if hasTable("_collections") {
		rows, err := tx.QueryContext(ctx, "SELECT id, options FROM _collections WHERE type = 'auth'")
		if err != nil {
			return err
		}
		type colRow struct {
			id      string
			options string
		}
		var cols []colRow
		for rows.Next() {
			var c colRow
			if err := rows.Scan(&c.id, &c.options); err != nil {
				rows.Close()
				return err
			}
			cols = append(cols, c)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		tokenSections := []string{"authToken", "fileToken", "verificationToken", "passwordResetToken", "emailChangeToken"}
		for _, c := range cols {
			if strings.TrimSpace(c.options) == "" {
				continue
			}
			var doc map[string]any
			if err := json.Unmarshal([]byte(c.options), &doc); err != nil {
				continue
			}
			changed := false
			for _, sec := range tokenSections {
				if m, ok := doc[sec].(map[string]any); ok {
					if s, ok := m["secret"].(string); ok && s != "" {
						tok, err := randomToken()
						if err != nil {
							return err
						}
						m["secret"] = tok
						changed = true
					}
				}
			}
			if changed {
				updated, err := json.Marshal(doc)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, "UPDATE _collections SET options = ? WHERE id = ?", string(updated), c.id); err != nil {
					return err
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "VACUUM"); err != nil {
		return err
	}
	return nil
}

// Create writes a portable backup ZIP to dstPath atomically (via temp file + rename
// when possible, or directly into dstPath).
func Create(ctx context.Context, dstPath string, opts CreateOptions) error {
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".portable-backup-*.zip")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return err
	}
	if err := Write(ctx, tmp, opts); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	ok = true
	return nil
}

// Write streams a portable backup ZIP into w.
func Write(ctx context.Context, w io.Writer, opts CreateOptions) error {
	if strings.TrimSpace(opts.App) == "" {
		return errors.New("portable backup requires an app identifier")
	}
	if opts.LiveDB == "" {
		return errors.New("portable backup requires LiveDB")
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 || maxBytes > DefaultMaxBytes {
		maxBytes = DefaultMaxBytes
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	storePrefixes := opts.StoreLocalPrefixes
	if storePrefixes == nil {
		storePrefixes = []string{"storage"}
	}

	scratch, err := os.MkdirTemp(opts.TempDir, "portable-backup-snap-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)

	snapPath := filepath.Join(scratch, "data.db")
	if err := SnapshotSQLite(ctx, opts.LiveDB, snapPath); err != nil {
		return err
	}
	if opts.SanitizeDB != nil {
		if err := opts.SanitizeDB(ctx, snapPath); err != nil {
			return err
		}
	}
	if err := CheckSQLiteIntegrity(ctx, snapPath); err != nil {
		return err
	}

	zw := zip.NewWriter(&limitedWriter{dst: w, remaining: maxBytes})
	zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, flate.BestSpeed)
	})

	seen := map[string]bool{}
	writeBytes := func(name string, method uint16, data []byte) error {
		if seen[name] {
			return fmt.Errorf("duplicate archive entry %s", name)
		}
		seen[name] = true
		h := &zip.FileHeader{Name: name, Method: method, Modified: nowFn().UTC()}
		fw, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		_, err = fw.Write(data)
		return err
	}
	writeFile := func(zipName, srcPath string, storeOnly bool) error {
		if seen[zipName] {
			return fmt.Errorf("duplicate archive entry %s", zipName)
		}
		info, err := os.Lstat(srcPath)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing non-regular file %s", zipName)
		}
		seen[zipName] = true
		h, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		h.Name = zipName
		if storeOnly {
			h.Method = zip.Store
		} else {
			h.Method = zip.Deflate
		}
		fw, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		f, err := os.Open(srcPath)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(fw, f)
		return err
	}

	manifest := Manifest{
		Format:    FormatV1,
		App:       opts.App,
		Version:   opts.Version,
		CreatedAt: nowFn().UTC().Format(time.RFC3339),
	}
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	manifestJSON = append(manifestJSON, '\n')
	if err := writeBytes("manifest.json", zip.Deflate, manifestJSON); err != nil {
		return err
	}

	if err := writeFile("local/data.db", snapPath, false); err != nil {
		return err
	}

	if opts.LocalDir != "" {
		info, err := os.Lstat(opts.LocalDir)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("LocalDir must be a real directory")
		}
		if err := filepath.WalkDir(opts.LocalDir, func(cur string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if cur == opts.LocalDir {
				return nil
			}
			relOS, err := filepath.Rel(opts.LocalDir, cur)
			if err != nil {
				return err
			}
			rel := filepath.ToSlash(relOS)
			if !safeRelPath(rel) {
				return fmt.Errorf("unsafe local path %q", rel)
			}
			if matchesPrefix(rel, opts.ExcludeLocal) {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if defaultExcludedLocal(rel) {
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			storeOnly := matchesPrefix(rel, storePrefixes)
			return writeFile("local/"+rel, cur, storeOnly)
		}); err != nil {
			return err
		}
	}

	for _, extra := range opts.ExtraLocal {
		rel := strings.TrimPrefix(path.Clean(extra.ZipPath), "/")
		if !safeRelPath(rel) {
			return fmt.Errorf("unsafe extra local path %q", extra.ZipPath)
		}
		if err := writeFile("local/"+rel, extra.SourcePath, extra.StoreOnly); err != nil {
			return err
		}
	}

	for _, entry := range opts.S3 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel := strings.TrimPrefix(path.Clean(entry.RelPath), "/")
		if !safeRelPath(rel) {
			return fmt.Errorf("unsafe s3 path %q", entry.RelPath)
		}
		zipName := "s3/" + rel
		if seen[zipName] {
			return fmt.Errorf("duplicate archive entry %s", zipName)
		}
		seen[zipName] = true
		method := zip.Deflate
		if entry.StoreOnly {
			method = zip.Store
		}
		h := &zip.FileHeader{Name: zipName, Method: method, Modified: nowFn().UTC()}
		fw, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		rc, err := entry.Open(ctx)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(fw, rc)
		closeErr := rc.Close()
		if err := errors.Join(copyErr, closeErr); err != nil {
			return err
		}
	}

	return zw.Close()
}

// ReadManifest inspects manifest.json inside a portable ZIP without extracting it.
func ReadManifest(zipPath string) (*Manifest, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidArchive, err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name == "manifest.json" {
			return decodeManifestEntry(f)
		}
	}
	return nil, fmt.Errorf("%w: missing manifest.json", ErrInvalidArchive)
}

func decodeManifestEntry(f *zip.File) (*Manifest, error) {
	if f.Mode()&os.ModeSymlink != 0 || f.FileInfo().IsDir() {
		return nil, fmt.Errorf("%w: invalid manifest.json entry", ErrInvalidArchive)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, maxManifestSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxManifestSize {
		return nil, fmt.Errorf("%w: manifest.json too large", ErrInvalidArchive)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%w: malformed manifest.json", ErrInvalidArchive)
	}
	if m.Format != FormatV1 || strings.TrimSpace(m.App) == "" {
		return nil, fmt.Errorf("%w: unsupported format or missing app", ErrInvalidArchive)
	}
	return &m, nil
}

// ExtractAndValidate extracts a portable backup ZIP into destDir while enforcing
// path safety, decompressed byte limits, manifest validation, and SQLite integrity.
func ExtractAndValidate(ctx context.Context, zipPath, destDir string, opts ExtractOptions) (*Extracted, error) {
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 || maxBytes > DefaultMaxBytes {
		maxBytes = DefaultMaxBytes
	}
	maxEntries := opts.MaxEntries
	if maxEntries <= 0 || maxEntries > DefaultMaxEntries {
		maxEntries = DefaultMaxEntries
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidArchive, err)
	}
	defer zr.Close()
	if len(zr.File) > maxEntries {
		return nil, fmt.Errorf("%w: archive has too many entries", ErrInvalidArchive)
	}

	localDir := filepath.Join(destDir, "local")
	s3Dir := filepath.Join(destDir, "s3")
	if err := os.MkdirAll(localDir, 0700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s3Dir, 0700); err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	var manifest *Manifest
	remaining := maxBytes

	for _, f := range zr.File {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: symlink entry %q", ErrInvalidArchive, f.Name)
		}
		if f.Method != zip.Store && f.Method != zip.Deflate {
			return nil, fmt.Errorf("%w: unsupported compression method on %q", ErrInvalidArchive, f.Name)
		}
		if !safeRelPath(f.Name) || seen[f.Name] {
			return nil, fmt.Errorf("%w: unsafe or duplicate entry %q", ErrInvalidArchive, f.Name)
		}
		seen[f.Name] = true

		if f.Name == "manifest.json" {
			m, err := decodeManifestEntry(f)
			if err != nil {
				return nil, err
			}
			manifest = m
			continue
		}
		var targetBase, rel string
		switch {
		case strings.HasPrefix(f.Name, "local/"):
			targetBase = localDir
			rel = strings.TrimPrefix(f.Name, "local/")
		case strings.HasPrefix(f.Name, "s3/"):
			targetBase = s3Dir
			rel = strings.TrimPrefix(f.Name, "s3/")
		default:
			return nil, fmt.Errorf("%w: unexpected entry %q", ErrInvalidArchive, f.Name)
		}
		if !safeRelPath(rel) {
			return nil, fmt.Errorf("%w: unsafe relative path %q", ErrInvalidArchive, f.Name)
		}
		if targetBase == localDir {
			base := path.Base(rel)
			if strings.HasSuffix(base, ".db-wal") || strings.HasSuffix(base, ".db-shm") || strings.HasSuffix(base, ".db-journal") || strings.HasPrefix(base, "data.db-") {
				return nil, fmt.Errorf("%w: forbidden sqlite sidecar %q", ErrInvalidArchive, f.Name)
			}
		}
		destPath := filepath.Join(targetBase, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(destPath), 0700); err != nil {
			return nil, err
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			_ = rc.Close()
			return nil, err
		}
		n, copyErr := io.Copy(out, io.LimitReader(rc, remaining+1))
		closeErr := errors.Join(rc.Close(), out.Close())
		if copyErr != nil || closeErr != nil {
			return nil, errors.Join(copyErr, closeErr)
		}
		if n > remaining {
			return nil, ErrArchiveTooLarge
		}
		remaining -= n
	}

	if manifest == nil {
		return nil, fmt.Errorf("%w: missing manifest.json", ErrInvalidArchive)
	}
	if opts.ExpectedApp != "" && manifest.App != opts.ExpectedApp {
		return nil, fmt.Errorf("%w: backup app %q does not match expected %q", ErrInvalidArchive, manifest.App, opts.ExpectedApp)
	}
	dbPath := filepath.Join(localDir, "data.db")
	st, err := os.Lstat(dbPath)
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: missing local/data.db", ErrInvalidArchive)
	}
	if err := CheckSQLiteIntegrity(ctx, dbPath); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidArchive, err)
	}
	if opts.ValidateDB != nil {
		if err := opts.ValidateDB(dbPath); err != nil {
			return nil, err
		}
	}
	return &Extracted{
		Manifest: *manifest,
		Dir:      destDir,
		LocalDir: localDir,
		S3Dir:    s3Dir,
		DBPath:   dbPath,
	}, nil
}
