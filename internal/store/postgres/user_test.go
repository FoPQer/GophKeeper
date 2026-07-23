package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	pgxmock "github.com/pashagolub/pgxmock/v4"
)

func newMockPool(t *testing.T) pgxmock.PgxPoolIface {
	t.Helper()
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	t.Cleanup(func() {
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet pgxmock expectations: %v", err)
		}
	})
	return mock
}

func TestUserStoreCreate(t *testing.T) {
	mock := newMockPool(t)
	store := newUserStoreFromQuerier(mock)

	id := uuid.New()
	now := time.Now()
	mock.ExpectQuery(`INSERT INTO users`).
		WithArgs("alice", pgxmock.AnyArg()).
		WillReturnRows(pgxmock.NewRows([]string{"id", "created_at"}).AddRow(id, now))

	u := &domain.User{Login: "alice", PasswordHash: "hash"}
	if err := store.Create(context.Background(), u); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if u.ID != id {
		t.Fatalf("ID: got %v, want %v", u.ID, id)
	}
	if u.CreatedAt.IsZero() {
		t.Fatal("CreatedAt must be set after Create")
	}
}

func TestUserStoreCreateConflict(t *testing.T) {
	mock := newMockPool(t)
	store := newUserStoreFromQuerier(mock)

	pgErr := &pgconn.PgError{Code: "23505"}
	mock.ExpectQuery(`INSERT INTO users`).
		WithArgs("alice", pgxmock.AnyArg()).
		WillReturnError(pgErr)

	u := &domain.User{Login: "alice", PasswordHash: "hash"}
	err := store.Create(context.Background(), u)
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
}

func TestUserStoreGetByLogin(t *testing.T) {
	mock := newMockPool(t)
	store := newUserStoreFromQuerier(mock)

	id := uuid.New()
	now := time.Now()
	mock.ExpectQuery(`SELECT id, login, password_hash, created_at FROM users WHERE login`).
		WithArgs("alice").
		WillReturnRows(pgxmock.NewRows([]string{"id", "login", "password_hash", "created_at"}).
			AddRow(id, "alice", "hash", now))

	u, err := store.GetByLogin(context.Background(), "alice")
	if err != nil {
		t.Fatalf("GetByLogin: %v", err)
	}
	if u.Login != "alice" || u.ID != id {
		t.Fatalf("unexpected user: %+v", u)
	}
}

func TestUserStoreGetByLoginNotFound(t *testing.T) {
	mock := newMockPool(t)
	store := newUserStoreFromQuerier(mock)

	mock.ExpectQuery(`SELECT id, login, password_hash, created_at FROM users WHERE login`).
		WithArgs("nobody").
		WillReturnRows(pgxmock.NewRows([]string{"id", "login", "password_hash", "created_at"}))

	_, err := store.GetByLogin(context.Background(), "nobody")
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestUserStoreGetByID(t *testing.T) {
	mock := newMockPool(t)
	store := newUserStoreFromQuerier(mock)

	id := uuid.New()
	now := time.Now()
	mock.ExpectQuery(`SELECT id, login, password_hash, created_at FROM users WHERE id`).
		WithArgs(id).
		WillReturnRows(pgxmock.NewRows([]string{"id", "login", "password_hash", "created_at"}).
			AddRow(id, "alice", "hash", now))

	u, err := store.GetByID(context.Background(), id)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if u.ID != id {
		t.Fatalf("ID: got %v, want %v", u.ID, id)
	}
}

func TestUserStoreGetByIDNotFound(t *testing.T) {
	mock := newMockPool(t)
	store := newUserStoreFromQuerier(mock)

	id := uuid.New()
	mock.ExpectQuery(`SELECT id, login, password_hash, created_at FROM users WHERE id`).
		WithArgs(id).
		WillReturnRows(pgxmock.NewRows([]string{"id", "login", "password_hash", "created_at"}))

	_, err := store.GetByID(context.Background(), id)
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}
