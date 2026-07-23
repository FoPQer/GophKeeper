package postgres

import (
	"context"
	"fmt"
	"iter"
	"time"

	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SecretStore implements the secret store backed by PostgreSQL.
type SecretStore struct {
	db querier
}

// NewSecretStore creates a SecretStore with the given connection pool.
func NewSecretStore(pool *pgxpool.Pool) *SecretStore {
	return &SecretStore{db: pool}
}

// newSecretStoreFromQuerier creates a SecretStore from an arbitrary querier (for tests).
func newSecretStoreFromQuerier(q querier) *SecretStore {
	return &SecretStore{db: q}
}

// Create inserts a new secret and populates the ID, Version, UpdatedAt, and CreatedAt fields.
func (s *SecretStore) Create(ctx context.Context, sec *domain.Secret) error {
	err := s.db.QueryRow(ctx,
		`INSERT INTO secrets (user_id, type, name, metadata, data)
		 VALUES ($1, $2, $3, $4, $5)
		 RETURNING id, version, updated_at, created_at`,
		sec.UserID, sec.Type, sec.Name, sec.Metadata, sec.Data,
	).Scan(&sec.ID, &sec.Version, &sec.UpdatedAt, &sec.CreatedAt)
	if err != nil {
		return fmt.Errorf("SecretStore.Create: %w", err)
	}
	return nil
}

// GetByID returns a secret by ID, verifying ownership.
// Returns domain.ErrNotFound if the secret does not exist or belongs to another user.
func (s *SecretStore) GetByID(ctx context.Context, id, userID uuid.UUID) (*domain.Secret, error) {
	sec := &domain.Secret{}
	err := s.db.QueryRow(ctx,
		`SELECT id, user_id, type, name, metadata, data, version, updated_at, created_at
		 FROM secrets WHERE id = $1 AND user_id = $2`,
		id, userID,
	).Scan(&sec.ID, &sec.UserID, &sec.Type, &sec.Name, &sec.Metadata,
		&sec.Data, &sec.Version, &sec.UpdatedAt, &sec.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("SecretStore.GetByID: %w", mapNoRows(err))
	}
	return sec, nil
}

// List returns an iterator over secrets for a user updated no earlier than since.
// Pass time.Time{} to iterate over all secrets.
// The iterator yields each secret or a non-nil error; callers must stop on error.
func (s *SecretStore) List(ctx context.Context, userID uuid.UUID, since time.Time) iter.Seq2[*domain.Secret, error] {
	return func(yield func(*domain.Secret, error) bool) {
		rows, err := s.db.Query(ctx,
			`SELECT id, user_id, type, name, metadata, data, version, updated_at, created_at
			 FROM secrets WHERE user_id = $1 AND updated_at >= $2
			 ORDER BY updated_at ASC`,
			userID, since,
		)
		if err != nil {
			yield(nil, fmt.Errorf("SecretStore.List: %w", err))
			return
		}
		defer rows.Close()
		for rows.Next() {
			sec := &domain.Secret{}
			if err = rows.Scan(&sec.ID, &sec.UserID, &sec.Type, &sec.Name, &sec.Metadata,
				&sec.Data, &sec.Version, &sec.UpdatedAt, &sec.CreatedAt); err != nil {
				yield(nil, fmt.Errorf("SecretStore.List scan: %w", err))
				return
			}
			if !yield(sec, nil) {
				return
			}
		}
		if err = rows.Err(); err != nil {
			yield(nil, fmt.Errorf("SecretStore.List rows: %w", err))
		}
	}
}

// Update updates secret fields and increments the version.
// Returns domain.ErrNotFound if the secret does not exist or belongs to another user.
func (s *SecretStore) Update(ctx context.Context, sec *domain.Secret) error {
	tag, err := s.db.Exec(ctx,
		`UPDATE secrets
		 SET name = $1, metadata = $2, data = $3, version = version + 1, updated_at = now()
		 WHERE id = $4 AND user_id = $5`,
		sec.Name, sec.Metadata, sec.Data, sec.ID, sec.UserID,
	)
	if err != nil {
		return fmt.Errorf("SecretStore.Update: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// Delete deletes a user's secret by ID.
// Returns domain.ErrNotFound if the secret does not exist or belongs to another user.
func (s *SecretStore) Delete(ctx context.Context, id, userID uuid.UUID) error {
	tag, err := s.db.Exec(ctx,
		`DELETE FROM secrets WHERE id = $1 AND user_id = $2`,
		id, userID,
	)
	if err != nil {
		return fmt.Errorf("SecretStore.Delete: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}
