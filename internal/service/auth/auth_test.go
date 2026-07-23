package auth_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/FopQer/GophKeeper/internal/service/auth"
	jwtpkg "github.com/FopQer/GophKeeper/pkg/jwt"
	"github.com/google/uuid"
)

var testSecret = bytes.Repeat([]byte{0x11}, 32)

// mockUserRepo implements auth.UserRepository using function fields.
type mockUserRepo struct {
	createFn     func(ctx context.Context, u *domain.User) error
	getByLoginFn func(ctx context.Context, login string) (*domain.User, error)
	getByIDFn    func(ctx context.Context, id uuid.UUID) (*domain.User, error)
}

func (m *mockUserRepo) Create(ctx context.Context, u *domain.User) error {
	if m.createFn != nil {
		return m.createFn(ctx, u)
	}
	u.ID = uuid.New()
	return nil
}

func (m *mockUserRepo) GetByLogin(ctx context.Context, login string) (*domain.User, error) {
	if m.getByLoginFn != nil {
		return m.getByLoginFn(ctx, login)
	}
	return nil, domain.ErrNotFound
}

func (m *mockUserRepo) GetByID(ctx context.Context, id uuid.UUID) (*domain.User, error) {
	if m.getByIDFn != nil {
		return m.getByIDFn(ctx, id)
	}
	return nil, domain.ErrNotFound
}

func newService(repo *mockUserRepo) *auth.Service {
	return auth.New(repo, testSecret)
}

func TestRegisterSuccess(t *testing.T) {
	svc := newService(&mockUserRepo{})
	token, err := svc.Register(context.Background(), "alice", "password123")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if token == "" {
		t.Fatal("expected non-empty token")
	}
	claims, err := jwtpkg.Verify(testSecret, token)
	if err != nil {
		t.Fatalf("token invalid: %v", err)
	}
	if claims.UserID == uuid.Nil {
		t.Fatal("expected non-nil userID in token")
	}
}

func TestRegisterConflict(t *testing.T) {
	repo := &mockUserRepo{
		createFn: func(_ context.Context, _ *domain.User) error {
			return domain.ErrConflict
		},
	}
	_, err := newService(repo).Register(context.Background(), "alice", "pass")
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
}

func TestLoginSuccess(t *testing.T) {
	// Register a user first to obtain a real bcrypt hash.
	var created domain.User
	repo := &mockUserRepo{
		createFn: func(_ context.Context, u *domain.User) error {
			u.ID = uuid.New()
			created = *u
			return nil
		},
	}
	svc := newService(repo)
	if _, err := svc.Register(context.Background(), "bob", "qwerty"); err != nil {
		t.Fatalf("Register: %v", err)
	}

	repo.getByLoginFn = func(_ context.Context, login string) (*domain.User, error) {
		if login == "bob" {
			return &created, nil
		}
		return nil, domain.ErrNotFound
	}

	token, err := svc.Login(context.Background(), "bob", "qwerty")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if token == "" {
		t.Fatal("expected non-empty token")
	}
}

func TestLoginUserNotFound(t *testing.T) {
	svc := newService(&mockUserRepo{})
	_, err := svc.Login(context.Background(), "nobody", "pass")
	if !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}
}

func TestLoginWrongPassword(t *testing.T) {
	var created domain.User
	repo := &mockUserRepo{
		createFn: func(_ context.Context, u *domain.User) error {
			u.ID = uuid.New()
			created = *u
			return nil
		},
	}
	svc := newService(repo)
	if _, err := svc.Register(context.Background(), "carol", "correct"); err != nil {
		t.Fatalf("Register: %v", err)
	}

	repo.getByLoginFn = func(_ context.Context, _ string) (*domain.User, error) {
		return &created, nil
	}

	_, err := svc.Login(context.Background(), "carol", "wrong")
	if !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}
}
