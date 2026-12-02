//go:build !cgo

package infrastructure

import (
	"fmt"

	"gorm.io/gorm"
)

func openSQLiteDialector(_ string) (gorm.Dialector, error) {
	return nil, fmt.Errorf("sqlite driver requires CGO; use SAILLET_DB_DRIVER=postgres")
}
