package infrastructure

import (
	"fmt"
	"log"
	"os"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func Open(driver, dsn string) (*gorm.DB, error) {
	var (
		d   gorm.Dialector
		err error
	)
	switch driver {
	case "sqlite":
		d, err = openSQLiteDialector(dsn)
		if err != nil {
			return nil, err
		}
	case "postgres":
		d = postgres.Open(dsn)
	default:
		return nil, fmt.Errorf("unsupported database driver")
	}
	db, err := gorm.Open(d, &gorm.Config{Logger: logger.New(log.New(os.Stderr, "db: ", 0), logger.Config{LogLevel: logger.Silent})})
	if err != nil {
		return nil, err
	}
	conn, err := db.DB()
	if err != nil {
		return nil, err
	}
	if driver == "sqlite" {
		conn.SetMaxOpenConns(1)
	}
	return db, nil
}
