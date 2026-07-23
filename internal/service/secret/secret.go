// Package secret implements private data management for users.
package secret

import (
	"context"
	"fmt"
	"iter"
	"time"

	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/FopQer/GophKeeper/pkg/crypto"
	"github.com/google/uuid"
)

// Repository describes the store operations required by the secret service.
type Repository interface {
	// Create stores a new secret and populates the ID, Version, UpdatedAt, and CreatedAt fields.
	Create(ctx context.Context, s *domain.Secret) error
	// GetByID returns a secret by ID, verifying ownership.
	GetByID(ctx context.Context, id, userID uuid.UUID) (*domain.Secret, error)
	// List returns an iterator over secrets for a user updated no earlier than since.
	List(ctx context.Context, userID uuid.UUID, since time.Time) iter.Seq2[*domain.Secret, error]
	// Update updates secret fields and increments the version.
	Update(ctx context.Context, s *domain.Secret) error
	// Delete deletes a user's secret by ID.
	Delete(ctx context.Context, id, userID uuid.UUID) error
}

// Service manages the secret lifecycle, transparently encrypting data.
// Encryption scheme: AES-256-GCM, key = HMAC-SHA256(masterKey, userID).
type Service struct {
	secrets   Repository
	masterKey []byte
}

// New creates a Service with the given repository and encryption master key.
func New(secrets Repository, masterKey []byte) *Service {
	return &Service{secrets: secrets, masterKey: masterKey}
}

// Create encrypts data and stores a new secret.
// Returns the secret with the Data field in plaintext.
func (s *Service) Create(ctx context.Context, userID uuid.UUID, typ domain.SecretType, name, metadata string, data []byte) (*domain.Secret, error) {
	encrypted, err := s.encrypt(userID, data)
	if err != nil {
		return nil, err
	}
	sec := &domain.Secret{
		UserID:   userID,
		Type:     typ,
		Name:     name,
		Metadata: metadata,
		Data:     encrypted,
	}
	if err = s.secrets.Create(ctx, sec); err != nil {
		return nil, err
	}
	sec.Data = data
	return sec, nil
}

// GetByID returns a secret with decrypted data.
// Returns domain.ErrNotFound if the secret does not exist or belongs to another user.
func (s *Service) GetByID(ctx context.Context, id, userID uuid.UUID) (*domain.Secret, error) {
	sec, err := s.secrets.GetByID(ctx, id, userID)
	if err != nil {
		return nil, err
	}
	sec.Data, err = s.decrypt(userID, sec.Data)
	if err != nil {
		return nil, fmt.Errorf("decrypt secret %s: %w", id, err)
	}
	return sec, nil
}

// List returns an iterator over the user's secrets with decrypted data.
// since is used for incremental sync; pass time.Time{} to iterate over all secrets.
// Decryption is applied in-flight as secrets are consumed from the store iterator.
func (s *Service) List(ctx context.Context, userID uuid.UUID, since time.Time) iter.Seq2[*domain.Secret, error] {
	return func(yield func(*domain.Secret, error) bool) {
		for sec, err := range s.secrets.List(ctx, userID, since) {
			if err != nil {
				yield(nil, err)
				return
			}
			sec.Data, err = s.decrypt(userID, sec.Data)
			if err != nil {
				yield(nil, fmt.Errorf("decrypt secret %s: %w", sec.ID, err))
				return
			}
			if !yield(sec, nil) {
				return
			}
		}
	}
}

// Update encrypts new data and updates the secret.
// Returns domain.ErrNotFound if the secret does not exist or belongs to another user.
func (s *Service) Update(ctx context.Context, id, userID uuid.UUID, name, metadata string, data []byte) error {
	encrypted, err := s.encrypt(userID, data)
	if err != nil {
		return err
	}
	return s.secrets.Update(ctx, &domain.Secret{
		ID:       id,
		UserID:   userID,
		Name:     name,
		Metadata: metadata,
		Data:     encrypted,
	})
}

// Delete deletes a user's secret.
// Returns domain.ErrNotFound if the secret does not exist or belongs to another user.
func (s *Service) Delete(ctx context.Context, id, userID uuid.UUID) error {
	return s.secrets.Delete(ctx, id, userID)
}

func (s *Service) encrypt(userID uuid.UUID, data []byte) ([]byte, error) {
	key := crypto.DeriveKey(s.masterKey, userID[:])
	encrypted, err := crypto.Encrypt(key, data)
	if err != nil {
		return nil, fmt.Errorf("encrypt: %w", err)
	}
	return encrypted, nil
}

func (s *Service) decrypt(userID uuid.UUID, data []byte) ([]byte, error) {
	key := crypto.DeriveKey(s.masterKey, userID[:])
	plaintext, err := crypto.Decrypt(key, data)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	return plaintext, nil
}
