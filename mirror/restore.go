package mirror

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	_ "github.com/mattn/go-sqlite3"

	"github.com/pocketcontext-labs/pocketcontext-core/atomicfile"
	"github.com/pocketcontext-labs/pocketcontext-core/portablebackup"
	"github.com/pocketcontext-labs/pocketcontext-core/sqliteuri"
)

var safeSQLIdent = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// RestoreInPlaceOptions configures an atomic in-process restore of a portable
// backup archive into a running SQLite database. System tables (sqlite_*, _*),
// the owner users table, and PreserveTables (such as live ingest tokens and
// transient sync queues) are left untouched so active sessions and replication
// streams continue uninterrupted.
type RestoreInPlaceOptions struct {
	ExpectedApp      string
	ArchivePath      string
	TargetDBPath     string
	TargetStorageDir string
	TempDir          string
	MaxBytes         int64
	PreserveTables   []string
	AfterRestore     func(ctx context.Context, db *sql.DB) error
}

// RestoreInPlaceResult summarizes the restored portable archive.
type RestoreInPlaceResult struct {
	App       string           `json:"app"`
	Version   string           `json:"version,omitempty"`
	Format    string           `json:"format"`
	CreatedAt string           `json:"created_at,omitempty"`
	Tables    map[string]int64 `json:"tables"`
	TotalRows int64            `json:"total_rows"`
}

// RestorePortableBackupInPlace validates a portable backup ZIP archive and
// replaces all non-preserved domain tables in TargetDBPath inside a single
// SQLite IMMEDIATE transaction using column-name intersection for forward and
// backward schema compatibility.
func RestorePortableBackupInPlace(ctx context.Context, opts RestoreInPlaceOptions) (*RestoreInPlaceResult, error) {
	if strings.TrimSpace(opts.ExpectedApp) == "" {
		return nil, errors.New("expected app name is required")
	}
	if strings.TrimSpace(opts.ArchivePath) == "" || strings.TrimSpace(opts.TargetDBPath) == "" {
		return nil, errors.New("archive path and target database path are required")
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = portablebackup.DefaultMaxBytes
	}
	tempBase := opts.TempDir
	if tempBase == "" {
		tempBase = os.TempDir()
	}
	if err := os.MkdirAll(tempBase, 0700); err != nil {
		return nil, fmt.Errorf("prepare restore scratch parent: %w", err)
	}
	scratch, err := os.MkdirTemp(tempBase, ".in-place-restore-*")
	if err != nil {
		return nil, fmt.Errorf("create restore scratch: %w", err)
	}
	defer os.RemoveAll(scratch)

	ext, err := portablebackup.ExtractAndValidate(ctx, opts.ArchivePath, scratch, portablebackup.ExtractOptions{
		ExpectedApp: opts.ExpectedApp,
		MaxBytes:    maxBytes,
		ValidateDB: func(dbPath string) error {
			return portablebackup.ValidateSafeSQLiteSchema(ctx, dbPath, portablebackup.SafeSchemaOptions{})
		},
	})
	if err != nil {
		return nil, err
	}

	preserve := map[string]bool{
		"users": true,
	}
	for _, t := range opts.PreserveTables {
		if k := strings.ToLower(strings.TrimSpace(t)); k != "" {
			preserve[k] = true
		}
	}

	u := sqliteuri.File(opts.TargetDBPath)
	u.RawQuery = "_busy_timeout=15000&_journal_mode=WAL"
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return nil, fmt.Errorf("open target database: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire target connection: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "PRAGMA trusted_schema = OFF"); err != nil {
		return nil, fmt.Errorf("set trusted_schema off: %w", err)
	}

	mainTables, err := listUserTables(ctx, conn, "main", preserve)
	if err != nil {
		return nil, fmt.Errorf("list target domain tables: %w", err)
	}

	if _, err := conn.ExecContext(ctx, "ATTACH DATABASE ? AS backup_src", ext.DBPath); err != nil {
		return nil, fmt.Errorf("attach backup database: %w", err)
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), "DETACH DATABASE backup_src")
	}()

	srcTableList, err := listUserTables(ctx, conn, "backup_src", preserve)
	if err != nil {
		return nil, fmt.Errorf("list backup domain tables: %w", err)
	}
	srcSet := make(map[string]bool, len(srcTableList))
	for _, t := range srcTableList {
		srcSet[t] = true
	}

	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys = OFF"); err != nil {
		return nil, fmt.Errorf("disable foreign keys for restore: %w", err)
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), "PRAGMA foreign_keys = ON")
	}()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return nil, fmt.Errorf("begin restore transaction: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()

	tableCounts := make(map[string]int64, len(mainTables))
	var totalRows int64

	for _, tbl := range mainTables {
		qTbl := quoteSQLIdent(tbl)
		if _, err := conn.ExecContext(ctx, "DELETE FROM main."+qTbl); err != nil {
			return nil, fmt.Errorf("clear table %s: %w", tbl, err)
		}
		if !srcSet[tbl] {
			tableCounts[tbl] = 0
			continue
		}
		mainCols, err := listTableColumns(ctx, conn, "main", tbl)
		if err != nil {
			return nil, fmt.Errorf("inspect target columns %s: %w", tbl, err)
		}
		srcCols, err := listTableColumns(ctx, conn, "backup_src", tbl)
		if err != nil {
			return nil, fmt.Errorf("inspect backup columns %s: %w", tbl, err)
		}
		srcColSet := make(map[string]bool, len(srcCols))
		for _, c := range srcCols {
			srcColSet[c] = true
		}
		common := make([]string, 0, len(mainCols))
		for _, c := range mainCols {
			if srcColSet[c] {
				common = append(common, quoteSQLIdent(c))
			}
		}
		if len(common) == 0 {
			tableCounts[tbl] = 0
			continue
		}
		colList := strings.Join(common, ", ")
		res, err := conn.ExecContext(
			ctx,
			fmt.Sprintf("INSERT INTO main.%s (%s) SELECT %s FROM backup_src.%s", qTbl, colList, colList, qTbl),
		)
		if err != nil {
			return nil, fmt.Errorf("restore table %s: %w", tbl, err)
		}
		n, _ := res.RowsAffected()
		tableCounts[tbl] = n
		totalRows += n
	}

	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return nil, fmt.Errorf("commit restore transaction: %w", err)
	}
	committed = true

	// Best-effort passive WAL checkpoint so standalone readers see fresh pages quickly.
	_, _ = conn.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)")

	// Release the single connection before running AfterRestore so callers may
	// safely query db without contending on MaxOpenConns(1).
	_, _ = conn.ExecContext(context.Background(), "PRAGMA foreign_keys = ON")
	_, _ = conn.ExecContext(context.Background(), "DETACH DATABASE backup_src")
	_ = conn.Close()

	if opts.AfterRestore != nil {
		if err := opts.AfterRestore(ctx, db); err != nil {
			return nil, fmt.Errorf("post-restore hook: %w", err)
		}
	}

	if strings.TrimSpace(opts.TargetStorageDir) != "" {
		storageSrc := filepath.Join(ext.LocalDir, "storage")
		if st, err := os.Stat(storageSrc); err == nil && st.IsDir() {
			if err := syncStorageDir(storageSrc, opts.TargetStorageDir); err != nil {
				return nil, fmt.Errorf("restore storage files: %w", err)
			}
		}
	}

	return &RestoreInPlaceResult{
		App:       ext.Manifest.App,
		Version:   ext.Manifest.Version,
		Format:    ext.Manifest.Format,
		CreatedAt: ext.Manifest.CreatedAt,
		Tables:    tableCounts,
		TotalRows: totalRows,
	}, nil
}

// ScrubTables deletes all rows from each listed table if that table exists in
// dbPath. Used during portable backup creation so live credentials and
// transient work queues never leak into archives.
func ScrubTables(ctx context.Context, dbPath string, tables ...string) error {
	u := sqliteuri.File(dbPath)
	u.RawQuery = "_busy_timeout=5000"
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return err
	}
	defer db.Close()
	for _, tbl := range tables {
		if !safeSQLIdent.MatchString(tbl) {
			return fmt.Errorf("unsafe table name %q", tbl)
		}
		var count int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", tbl).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			if _, err := db.ExecContext(ctx, "DELETE FROM "+quoteSQLIdent(tbl)); err != nil {
				return fmt.Errorf("scrub %s: %w", tbl, err)
			}
		}
	}
	return nil
}

// PreserveLocalUserAuth re-enables standalone password authentication on the
// restored users collection (which hosted archives may have disabled in favor
// of external identity sign-in) and, when existingDBPath already has a local
// owner account, copies its password hash and tokenKey into restoredDBPath so
// offline CLI restores never lock out the local reader password.
func PreserveLocalUserAuth(ctx context.Context, existingDBPath, restoredDBPath, ownerEmail string) error {
	dstURI := sqliteuri.File(restoredDBPath)
	dstURI.RawQuery = "_busy_timeout=5000"
	dstDB, err := sql.Open("sqlite3", dstURI.String())
	if err != nil {
		return err
	}
	defer dstDB.Close()

	// Ensure standalone password auth is enabled on the restored users collection.
	var hasCollections int
	if err := dstDB.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='_collections'").Scan(&hasCollections); err == nil && hasCollections > 0 {
		_, _ = dstDB.ExecContext(
			ctx,
			`UPDATE _collections
			 SET options = json_set(options, '$.passwordAuth.enabled', json('true'))
			 WHERE name = 'users' AND options != '' AND json_valid(options)`,
		)
	}

	if strings.TrimSpace(existingDBPath) == "" {
		return nil
	}
	if _, err := os.Stat(existingDBPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	existingURI := sqliteuri.File(existingDBPath)
	existingURI.RawQuery = "_busy_timeout=5000&mode=ro"
	srcDB, err := sql.Open("sqlite3", existingURI.String())
	if err != nil {
		return nil
	}
	defer srcDB.Close()

	var passwordHash, tokenKey string
	err = srcDB.QueryRowContext(
		ctx,
		"SELECT COALESCE(password, ''), COALESCE(tokenKey, '') FROM users ORDER BY created ASC LIMIT 1",
	).Scan(&passwordHash, &tokenKey)
	if err != nil || passwordHash == "" {
		return nil
	}

	var hasUsers int
	if err := dstDB.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='users'").Scan(&hasUsers); err != nil || hasUsers == 0 {
		return err
	}
	if strings.TrimSpace(ownerEmail) != "" {
		_, err = dstDB.ExecContext(
			ctx,
			"UPDATE users SET email = ?, password = ?, tokenKey = ? WHERE id = (SELECT id FROM users ORDER BY created ASC LIMIT 1)",
			ownerEmail, passwordHash, tokenKey,
		)
	} else {
		_, err = dstDB.ExecContext(
			ctx,
			"UPDATE users SET password = ?, tokenKey = ? WHERE id = (SELECT id FROM users ORDER BY created ASC LIMIT 1)",
			passwordHash, tokenKey,
		)
	}
	return err
}

func listUserTables(ctx context.Context, conn *sql.Conn, schema string, preserve map[string]bool) ([]string, error) {
	if schema != "main" && schema != "backup_src" {
		return nil, fmt.Errorf("invalid schema %q", schema)
	}
	rows, err := conn.QueryContext(
		ctx,
		fmt.Sprintf("SELECT name FROM %s.sqlite_master WHERE type='table' ORDER BY name ASC", schema),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		low := strings.ToLower(name)
		if strings.HasPrefix(low, "sqlite_") || strings.HasPrefix(low, "_") || preserve[low] {
			continue
		}
		if !safeSQLIdent.MatchString(name) {
			continue
		}
		out = append(out, name)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

func listTableColumns(ctx context.Context, conn *sql.Conn, schema, table string) ([]string, error) {
	if schema != "main" && schema != "backup_src" {
		return nil, fmt.Errorf("invalid schema %q", schema)
	}
	if !safeSQLIdent.MatchString(table) {
		return nil, fmt.Errorf("unsafe table name %q", table)
	}
	rows, err := conn.QueryContext(
		ctx,
		fmt.Sprintf("PRAGMA %s.table_info(%s)", schema, quoteSQLIdent(table)),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var cols []string
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		if safeSQLIdent.MatchString(name) {
			cols = append(cols, name)
		}
	}
	return cols, rows.Err()
}

func quoteSQLIdent(ident string) string {
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}

func syncStorageDir(src, dst string) error {
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0700); err != nil {
		return err
	}
	return filepath.WalkDir(src, func(cur string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, cur)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		return atomicfile.CopyFile(cur, target)
	})
}
