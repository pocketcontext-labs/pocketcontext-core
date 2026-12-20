// Package database configures PocketBase's writer with the same SQLite library
// used by the read-only query engine, so both share SQLite's process-local locks.
package database

import (
	"database/sql"
	"github.com/pocketcontext-labs/pocketcontext-core/sqliteuri"
	"path/filepath"

	"ganigeorgiev.com/pocketbase/dbx"
	sqlite3 "github.com/mattn/go-sqlite3"
)

func init() {
	sql.Register("context_writer", &sqlite3.SQLiteDriver{ConnectHook: func(conn *sqlite3.SQLiteConn) error {
		_, err := conn.Exec(`PRAGMA busy_timeout = 10000;
PRAGMA journal_mode = WAL;
PRAGMA journal_size_limit = 200000000;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA temp_store = MEMORY;
PRAGMA cache_size = -32000;`, nil)
		return err
	}})
	dbx.BuilderFuncMap["context_writer"] = dbx.BuilderFuncMap["sqlite3"]
}

func Connect(path string) (*dbx.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	u := sqliteuri.File(abs)
	q := u.Query()
	q.Set("_txlock", "immediate")
	u.RawQuery = q.Encode()
	return dbx.Open("context_writer", u.String())
}
