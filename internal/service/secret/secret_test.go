package secret_test

import (
	"bytes"
	"context"
	"errors"
	"iter"
	"testing"
	"time"

	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/FopQer/GophKeeper/internal/service/secret"
	"github.com/google/uuid"
)

var masterKey = bytes.Repeat([]byte{0x22}, 32)

// mockSecretRepo implements secret.Repository using function fields.
type mockSecretRepo struct {
	createFn  func(ctx context.Context, s *domain.Secret) error
	getByIDFn func(ctx context.Context, id, userID uuid.UUID) (*domain.Secret, error)
	listFn    func(ctx context.Context, userID uuid.UUID, since time.Time) iter.Seq2[*domain.Secret, error]
	updateFn  func(ctx context.Context, s *domain.Secret) error
	deleteFn  func(ctx context.Context, id, userID uuid.UUID) error
}

func (m *mockSecretRepo) Create(ctx context.Context, s *domain.Secret) error {
	if m.createFn != nil {
		return m.createFn(ctx, s)
	}
	s.ID = uuid.New()
	s.Version = 1
	s.UpdatedAt = time.Now()
	s.CreatedAt = time.Now()
	return nil
}

func (m *mockSecretRepo) GetByID(ctx context.Context, id, userID uuid.UUID) (*domain.Secret, error) {
	if m.getByIDFn != nil {
		return m.getByIDFn(ctx, id, userID)
	}
	return nil, domain.ErrNotFound
}

func (m *mockSecretRepo) List(ctx context.Context, userID uuid.UUID, since time.Time) iter.Seq2[*domain.Secret, error] {
	if m.listFn != nil {
		return m.listFn(ctx, userID, since)
	}
	return func(yield func(*domain.Secret, error) bool) {}
}

func (m *mockSecretRepo) Update(ctx context.Context, s *domain.Secret) error {
	if m.updateFn != nil {
		return m.updateFn(ctx, s)
	}
	return nil
}

func (m *mockSecretRepo) Delete(ctx context.Context, id, userID uuid.UUID) error {
	if m.deleteFn != nil {
		return m.deleteFn(ctx, id, userID)
	}
	return nil
}

func newService(repo *mockSecretRepo) *secret.Service {
	return secret.New(repo, masterKey)
}

// collectList drains a List iterator into a slice, returning the first error encountered.
func collectList(seq iter.Seq2[*domain.Secret, error]) ([]*domain.Secret, error) {
	var result []*domain.Secret
	for sec, err := range seq {
		if err != nil {
			return nil, err
		}
		result = append(result, sec)
	}
	return result, nil
}

func TestCreateEncryptsData(t *testing.T) {
	plain := []byte("my password")
	var storedData []byte

	repo := &mockSecretRepo{
		createFn: func(_ context.Context, s *domain.Secret) error {
			storedData = s.Data
			s.ID = uuid.New()
			return nil
		},
	}
	svc := newService(repo)
	userID := uuid.New()

	got, err := svc.Create(context.Background(), userID, domain.SecretTypeText, "test", "", plain)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if bytes.Equal(storedData, plain) {
		t.Fatal("data must be encrypted before storing")
	}
	if !bytes.Equal(got.Data, plain) {
		t.Fatal("returned secret must contain plaintext data")
	}
}

func TestGetByIDDecryptsData(t *testing.T) {
	userID := uuid.New()
	plain := []byte("secret text")

	// Create a secret first to obtain an encrypted slice.
	var encryptedData []byte
	repo := &mockSecretRepo{
		createFn: func(_ context.Context, s *domain.Secret) error {
			encryptedData = s.Data
			s.ID = uuid.New()
			return nil
		},
	}
	svc := newService(repo)
	created, _ := svc.Create(context.Background(), userID, domain.SecretTypeText, "n", "", plain)

	repo.getByIDFn = func(_ context.Context, id, uid uuid.UUID) (*domain.Secret, error) {
		return &domain.Secret{
			ID:     created.ID,
			UserID: userID,
			Data:   encryptedData,
		}, nil
	}

	got, err := svc.GetByID(context.Background(), created.ID, userID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if !bytes.Equal(got.Data, plain) {
		t.Fatalf("decrypted: got %q, want %q", got.Data, plain)
	}
}

func TestGetByIDNotFound(t *testing.T) {
	svc := newService(&mockSecretRepo{})
	_, err := svc.GetByID(context.Background(), uuid.New(), uuid.New())
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestListDecryptsAll(t *testing.T) {
	userID := uuid.New()
	plain1 := []byte("alpha")
	plain2 := []byte("beta")

	var enc1, enc2 []byte
	callCount := 0
	repo := &mockSecretRepo{
		createFn: func(_ context.Context, s *domain.Secret) error {
			callCount++
			if callCount == 1 {
				enc1 = s.Data
			} else {
				enc2 = s.Data
			}
			s.ID = uuid.New()
			return nil
		},
	}
	svc := newService(repo)
	id1, _ := svc.Create(context.Background(), userID, domain.SecretTypeText, "a", "", plain1)
	id2, _ := svc.Create(context.Background(), userID, domain.SecretTypeText, "b", "", plain2)

	repo.listFn = func(_ context.Context, _ uuid.UUID, _ time.Time) iter.Seq2[*domain.Secret, error] {
		items := []*domain.Secret{
			{ID: id1.ID, UserID: userID, Data: enc1},
			{ID: id2.ID, UserID: userID, Data: enc2},
		}
		return func(yield func(*domain.Secret, error) bool) {
			for _, s := range items {
				if !yield(s, nil) {
					return
				}
			}
		}
	}

	list, err := collectList(svc.List(context.Background(), userID, time.Time{}))
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 secrets, got %d", len(list))
	}
	if !bytes.Equal(list[0].Data, plain1) || !bytes.Equal(list[1].Data, plain2) {
		t.Fatal("List must return decrypted data")
	}
}

func TestUpdateEncryptsData(t *testing.T) {
	userID := uuid.New()
	plain := []byte("new data")
	var storedData []byte

	repo := &mockSecretRepo{
		updateFn: func(_ context.Context, s *domain.Secret) error {
			storedData = s.Data
			return nil
		},
	}
	svc := newService(repo)

	if err := svc.Update(context.Background(), uuid.New(), userID, "name", "meta", plain); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if bytes.Equal(storedData, plain) {
		t.Fatal("data must be encrypted before updating")
	}
}

func TestUpdateNotFound(t *testing.T) {
	repo := &mockSecretRepo{
		updateFn: func(_ context.Context, _ *domain.Secret) error {
			return domain.ErrNotFound
		},
	}
	err := newService(repo).Update(context.Background(), uuid.New(), uuid.New(), "", "", []byte("x"))
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestDeleteDelegates(t *testing.T) {
	called := false
	repo := &mockSecretRepo{
		deleteFn: func(_ context.Context, _, _ uuid.UUID) error {
			called = true
			return nil
		},
	}
	if err := newService(repo).Delete(context.Background(), uuid.New(), uuid.New()); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if !called {
		t.Fatal("Delete must call the repository")
	}
}

func TestDeleteNotFound(t *testing.T) {
	repo := &mockSecretRepo{
		deleteFn: func(_ context.Context, _, _ uuid.UUID) error {
			return domain.ErrNotFound
		},
	}
	err := newService(repo).Delete(context.Background(), uuid.New(), uuid.New())
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestEncryptionIsolatedPerUser(t *testing.T) {
	userA := uuid.New()
	userB := uuid.New()
	plain := []byte("same secret")

	var encA, encB []byte
	call := 0
	repo := &mockSecretRepo{
		createFn: func(_ context.Context, s *domain.Secret) error {
			call++
			if call == 1 {
				encA = s.Data
			} else {
				encB = s.Data
			}
			s.ID = uuid.New()
			return nil
		},
	}
	svc := newService(repo)
	svc.Create(context.Background(), userA, domain.SecretTypeText, "n", "", plain) //nolint:errcheck
	svc.Create(context.Background(), userB, domain.SecretTypeText, "n", "", plain) //nolint:errcheck

	if bytes.Equal(encA, encB) {
		t.Fatal("different users must produce different ciphertexts (different derived keys + random nonce)")
	}
}
