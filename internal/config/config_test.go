package config_test

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/FopQer/GophKeeper/internal/config"
)

func hex32() string {
	return hex.EncodeToString(make([]byte, 32))
}

func setEnv(t *testing.T, pairs ...string) {
	t.Helper()
	for i := 0; i < len(pairs); i += 2 {
		t.Setenv(pairs[i], pairs[i+1])
	}
}

func TestLoadSuccess(t *testing.T) {
	setEnv(t,
		"DATABASE_DSN", "postgres://localhost/db",
		"JWT_SECRET", hex32(),
		"MASTER_KEY", hex32(),
	)
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Addr != ":8080" {
		t.Fatalf("default addr: got %s", cfg.Addr)
	}
	if cfg.DatabaseDSN == "" {
		t.Fatal("DatabaseDSN empty")
	}
	if len(cfg.JWTSecret) != 32 {
		t.Fatalf("JWTSecret: want 32 bytes, got %d", len(cfg.JWTSecret))
	}
	if len(cfg.MasterKey) != 32 {
		t.Fatalf("MasterKey: want 32 bytes, got %d", len(cfg.MasterKey))
	}
}

func TestLoadCustomAddr(t *testing.T) {
	setEnv(t,
		"SERVER_ADDR", ":9090",
		"DATABASE_DSN", "postgres://localhost/db",
		"JWT_SECRET", hex32(),
		"MASTER_KEY", hex32(),
	)
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Addr != ":9090" {
		t.Fatalf("addr: got %s, want :9090", cfg.Addr)
	}
}

func TestLoadMissingDSN(t *testing.T) {
	t.Setenv("DATABASE_DSN", "")
	t.Setenv("JWT_SECRET", hex32())
	t.Setenv("MASTER_KEY", hex32())
	if _, err := config.Load(); err == nil {
		t.Fatal("expected error when DATABASE_DSN is missing")
	}
}

func TestLoadMissingJWTSecret(t *testing.T) {
	setEnv(t,
		"DATABASE_DSN", "postgres://localhost/db",
		"JWT_SECRET", "",
		"MASTER_KEY", hex32(),
	)
	if _, err := config.Load(); err == nil {
		t.Fatal("expected error when JWT_SECRET is missing")
	}
}

func TestLoadMissingMasterKey(t *testing.T) {
	setEnv(t,
		"DATABASE_DSN", "postgres://localhost/db",
		"JWT_SECRET", hex32(),
		"MASTER_KEY", "",
	)
	if _, err := config.Load(); err == nil {
		t.Fatal("expected error when MASTER_KEY is missing")
	}
}

func TestLoadInvalidHex(t *testing.T) {
	setEnv(t,
		"DATABASE_DSN", "postgres://localhost/db",
		"JWT_SECRET", "not-hex",
		"MASTER_KEY", hex32(),
	)
	if _, err := config.Load(); err == nil {
		t.Fatal("expected error on invalid hex")
	}
}

func TestLoadKeyTooShort(t *testing.T) {
	setEnv(t,
		"DATABASE_DSN", "postgres://localhost/db",
		"JWT_SECRET", strings.Repeat("aa", 16), // 16 bytes instead of 32
		"MASTER_KEY", hex32(),
	)
	if _, err := config.Load(); err == nil {
		t.Fatal("expected error on key shorter than 32 bytes")
	}
}
