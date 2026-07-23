// Package handler contains HTTP handlers and middleware for the Echo server.
package handler

import (
	"context"
	"iter"
	"time"

	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/google/uuid"
)

// authService describes the auth service methods used by handlers.
type authService interface {
	Register(ctx context.Context, login, password string) (string, error)
	Login(ctx context.Context, login, password string) (string, error)
}

// secretService describes the secret service methods used by handlers.
type secretService interface {
	Create(ctx context.Context, userID uuid.UUID, typ domain.SecretType, name, metadata string, data []byte) (*domain.Secret, error)
	GetByID(ctx context.Context, id, userID uuid.UUID) (*domain.Secret, error)
	List(ctx context.Context, userID uuid.UUID, since time.Time) iter.Seq2[*domain.Secret, error]
	Update(ctx context.Context, id, userID uuid.UUID, name, metadata string, data []byte) error
	Delete(ctx context.Context, id, userID uuid.UUID) error
}

// Handler aggregates dependencies for all server HTTP handlers.
type Handler struct {
	auth      authService
	secrets   secretService
	jwtSecret []byte
}

// New creates a Handler with the given services and JWT secret for middleware.
func New(auth authService, secrets secretService, jwtSecret []byte) *Handler {
	return &Handler{auth: auth, secrets: secrets, jwtSecret: jwtSecret}
}
