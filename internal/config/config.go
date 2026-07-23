// Package config loads server configuration from environment variables.
package config

import (
	"encoding/hex"
	"fmt"
	"os"
)

// Config holds server startup parameters.
type Config struct {
	// Addr is the HTTP server listen address (default :8080).
	Addr string
	// DatabaseDSN is the PostgreSQL connection string.
	DatabaseDSN string
	// JWTSecret is the JWT signing key (32 bytes).
	JWTSecret []byte
	// MasterKey is the data encryption master key (32 bytes).
	MasterKey []byte
}

// Load reads configuration from environment variables:
// SERVER_ADDR, DATABASE_DSN, JWT_SECRET (hex), MASTER_KEY (hex).
func Load() (*Config, error) {
	addr := os.Getenv("SERVER_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	dsn := os.Getenv("DATABASE_DSN")
	if dsn == "" {
		return nil, fmt.Errorf("DATABASE_DSN is required")
	}
	jwtSecret, err := requireHexKey("JWT_SECRET")
	if err != nil {
		return nil, err
	}
	masterKey, err := requireHexKey("MASTER_KEY")
	if err != nil {
		return nil, err
	}
	return &Config{
		Addr:        addr,
		DatabaseDSN: dsn,
		JWTSecret:   jwtSecret,
		MasterKey:   masterKey,
	}, nil
}

func requireHexKey(envVar string) ([]byte, error) {
	raw := os.Getenv(envVar)
	if raw == "" {
		return nil, fmt.Errorf("%s is required", envVar)
	}
	key, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%s must be a hex-encoded 32-byte key: %w", envVar, err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("%s must be exactly 32 bytes (64 hex chars)", envVar)
	}
	return key, nil
}
