// Package postgres implements PostgreSQL-backed data stores.
package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// querier abstracts the pgxpool.Pool methods used by the stores,
// allowing mock implementations to be substituted in tests.
type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// UserStore implements the user store backed by PostgreSQL.
type UserStore struct {
	db querier
}

// NewUserStore creates a UserStore with the given connection pool.
func NewUserStore(pool *pgxpool.Pool) *UserStore {
	return &UserStore{db: pool}
}

// newUserStoreFromQuerier creates a UserStore from an arbitrary querier (for tests).
func newUserStoreFromQuerier(q querier) *UserStore {
	return &UserStore{db: q}
}

// Create inserts a new user and populates the ID and CreatedAt fields.
func (s *UserStore) Create(ctx context.Context, u *domain.User) error {
	err := s.db.QueryRow(ctx,
		`INSERT INTO users (login, password_hash) VALUES ($1, $2)
		 RETURNING id, created_at`,
		u.Login, u.PasswordHash,
	).Scan(&u.ID, &u.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return domain.ErrConflict
		}
		return fmt.Errorf("UserStore.Create: %w", err)
	}
	return nil
}

// GetByLogin returns a user by login or domain.ErrNotFound.
func (s *UserStore) GetByLogin(ctx context.Context, login string) (*domain.User, error) {
	u := &domain.User{}
	err := s.db.QueryRow(ctx,
		`SELECT id, login, password_hash, created_at FROM users WHERE login = $1`,
		login,
	).Scan(&u.ID, &u.Login, &u.PasswordHash, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("UserStore.GetByLogin: %w", err)
	}
	return u, nil
}

// GetByID returns a user by UUID or domain.ErrNotFound.
func (s *UserStore) GetByID(ctx context.Context, id uuid.UUID) (*domain.User, error) {
	u := &domain.User{}
	err := s.db.QueryRow(ctx,
		`SELECT id, login, password_hash, created_at FROM users WHERE id = $1`,
		id,
	).Scan(&u.ID, &u.Login, &u.PasswordHash, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("UserStore.GetByID: %w", err)
	}
	return u, nil
}
