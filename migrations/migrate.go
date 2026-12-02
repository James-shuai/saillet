package migrations

import (
	"crypto/sha256"
	"embed"
	"fmt"
	"gorm.io/gorm"
	"strings"
)

//go:embed sqlite/*.sql postgres/*.sql
var files embed.FS

// Apply is only called by the explicit migrate CLI. Changed historical SQL is rejected.
func Apply(db *gorm.DB, driver string) error {
	if err := db.Exec("CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, checksum TEXT NOT NULL)").Error; err != nil {
		return err
	}
	entries, err := files.ReadDir(driver)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		b, _ := files.ReadFile(driver + "/" + entry.Name())
		sum := fmt.Sprintf("%x", sha256.Sum256(b))
		var rows []struct{ Checksum string }
		if err = db.Raw("SELECT checksum FROM schema_migrations WHERE version = ?", entry.Name()).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) > 0 {
			if rows[0].Checksum != sum {
				return fmt.Errorf("migration checksum changed: %s", entry.Name())
			}
			continue
		}
		err = db.Transaction(func(tx *gorm.DB) error {
			for _, statement := range strings.Split(string(b), ";") {
				if strings.TrimSpace(statement) != "" {
					if e := tx.Exec(statement).Error; e != nil {
						return e
					}
				}
			}
			return tx.Exec("INSERT INTO schema_migrations(version,checksum) VALUES (?,?)", entry.Name(), sum).Error
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// Verify checks the full compiled schema without creating or modifying any tables.
// A newly built server must not declare readiness against an older database.
func Verify(db *gorm.DB, driver string) error {
	entries, err := files.ReadDir(driver)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		b, err := files.ReadFile(driver + "/" + entry.Name())
		if err != nil {
			return err
		}
		want := fmt.Sprintf("%x", sha256.Sum256(b))
		var rows []struct{ Checksum string }
		if err := db.Raw("SELECT checksum FROM schema_migrations WHERE version = ?", entry.Name()).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) != 1 || rows[0].Checksum != want {
			return fmt.Errorf("migration required or checksum mismatch: %s", entry.Name())
		}
	}
	return nil
}
