package db

import (
	"database/sql"
	"log"
	"os"

	_ "github.com/go-sql-driver/mysql"
)

var DB *sql.DB

func InitDB() {
	var err error
	dsn := os.Getenv("DB_DSN")
	if dsn == "" {
		log.Fatal("DB_DSN environment variable is not set")
	}

	DB, err = sql.Open("mysql", dsn)
	if err != nil {
		log.Fatalf("failed to open db: %v", err)
	}

	if err = DB.Ping(); err != nil {
		log.Fatalf("failed to connect to db: %v", err)
	}

	DB.SetMaxOpenConns(25)
	DB.SetMaxIdleConns(25)

	log.Println("connected to MariaDB")

	migrateSchema()
}

func migrateSchema() {
	queries := []string{
		"ALTER TABLE users ADD COLUMN IF NOT EXISTS role VARCHAR(50) NOT NULL DEFAULT 'security'",
		"ALTER TABLE users ADD COLUMN IF NOT EXISTS status VARCHAR(20) NOT NULL DEFAULT 'pending'",
		"ALTER TABLE users ADD COLUMN IF NOT EXISTS is_admin BOOLEAN NOT NULL DEFAULT FALSE",
		"ALTER TABLE users ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMP NULL",
		"ALTER TABLE users ADD COLUMN IF NOT EXISTS reviewed_by VARCHAR(255) NULL",
		"ALTER TABLE sessions ADD COLUMN IF NOT EXISTS fingerprint_hash VARCHAR(64) NULL",
		"ALTER TABLE sessions ADD COLUMN IF NOT EXISTS last_ip VARCHAR(45) NULL",
		"ALTER TABLE sessions ADD COLUMN IF NOT EXISTS trust_score INT NOT NULL DEFAULT 100",
		`CREATE TABLE IF NOT EXISTS security_events (
			id INT AUTO_INCREMENT PRIMARY KEY,
			user_id INT NULL,
			session_id INT NULL,
			event_type VARCHAR(64) NOT NULL,
			severity VARCHAR(20) NOT NULL DEFAULT 'medium',
			description TEXT NOT NULL,
			expected_ip VARCHAR(45) NULL,
			observed_ip VARCHAR(45) NULL,
			expected_ua VARCHAR(255) NULL,
			observed_ua VARCHAR(255) NULL,
			action_taken VARCHAR(64) NOT NULL DEFAULT 'logged',
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
	}

	for _, q := range queries {
		if _, err := DB.Exec(q); err != nil {
			log.Printf("warning executing migration [%s]: %v", q, err)
		}
	}
}
