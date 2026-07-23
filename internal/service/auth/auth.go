// Package auth implements user registration and authentication.
package auth

import (
	"context"
	"fmt"

	"github.com/FopQer/GophKeeper/internal/domain"
	jwtpkg "github.com/FopQer/GophKeeper/pkg/jwt"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// UserRepository describes the store operations required by the auth service.
type UserRepository interface {
	// Create stores a new user and populates the ID and CreatedAt fields.
	Create(ctx context.Context, u *domain.User) error
	// GetByLogin returns a user by login or domain.ErrNotFound.
	GetByLogin(ctx context.Context, login string) (*domain.User, error)
	// GetByID returns a user by UUID or domain.ErrNotFound.
	GetByID(ctx context.Context, id uuid.UUID) (*domain.User, error)
}

// Service handles user registration and login.
type Service struct {
	users     UserRepository
	jwtSecret []byte
}

// New creates a Service with the given repository and JWT secret.
func New(users UserRepository, jwtSecret []byte) *Service {
	return &Service{users: users, jwtSecret: jwtSecret}
}

// Register creates a new user and returns a signed JWT.
// Returns domain.ErrConflict if the login is already taken.
func (s *Service) Register(ctx context.Context, login, password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("bcrypt: %w", err)
	}
	u := &domain.User{Login: login, PasswordHash: string(hash)}
	if err = s.users.Create(ctx, u); err != nil {
		return "", err
	}
	return jwtpkg.Issue(s.jwtSecret, u.ID)
}

// Login validates credentials and returns a signed JWT.
// Returns domain.ErrUnauthorized on invalid login or password.
func (s *Service) Login(ctx context.Context, login, password string) (string, error) {
	u, err := s.users.GetByLogin(ctx, login)
	if err != nil {
		return "", domain.ErrUnauthorized
	}
	if err = bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return "", domain.ErrUnauthorized
	}
	return jwtpkg.Issue(s.jwtSecret, u.ID)
}
