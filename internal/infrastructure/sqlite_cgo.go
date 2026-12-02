//go:build cgo

package infrastructure

import (
	"os"
	"path/filepath"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func openSQLiteDialector(dsn string) (gorm.Dialector, error) {
	if err := os.MkdirAll(filepath.Dir(dsn), 0700); err != nil {
		return nil, err
	}
	return sqlite.Open(dsn + "?_foreign_keys=on&_journal_mode=WAL&_busy_timeout=5000"), nil
}
