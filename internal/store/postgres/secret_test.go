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

func TestSecretStoreCreate(t *testing.T) {
	mock := newMockPool(t)
	store := newSecretStoreFromQuerier(mock)

	id := uuid.New()
	userID := uuid.New()
	now := time.Now()

	mock.ExpectQuery(`INSERT INTO secrets`).
		WithArgs(userID, domain.SecretTypeText, "note", "meta", pgxmock.AnyArg()).
		WillReturnRows(pgxmock.NewRows([]string{"id", "version", "updated_at", "created_at"}).
			AddRow(id, 1, now, now))

	sec := &domain.Secret{
		UserID:   userID,
		Type:     domain.SecretTypeText,
		Name:     "note",
		Metadata: "meta",
		Data:     []byte("encrypted"),
	}
	if err := store.Create(context.Background(), sec); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if sec.ID != id || sec.Version != 1 {
		t.Fatalf("unexpected result: id=%v version=%d", sec.ID, sec.Version)
	}
}

func TestSecretStoreCreateError(t *testing.T) {
	mock := newMockPool(t)
	store := newSecretStoreFromQuerier(mock)

	mock.ExpectQuery(`INSERT INTO secrets`).
		WithArgs(pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
		WillReturnError(errors.New("db error"))

	sec := &domain.Secret{UserID: uuid.New(), Type: domain.SecretTypeText}
	if err := store.Create(context.Background(), sec); err == nil {
		t.Fatal("expected error")
	}
}

func TestSecretStoreGetByID(t *testing.T) {
	mock := newMockPool(t)
	store := newSecretStoreFromQuerier(mock)

	id, userID := uuid.New(), uuid.New()
	now := time.Now()

	mock.ExpectQuery(`SELECT id, user_id, type, name, metadata, data, version, updated_at, created_at`).
		WithArgs(id, userID).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "user_id", "type", "name", "metadata", "data", "version", "updated_at", "created_at",
		}).AddRow(id, userID, domain.SecretTypeText, "note", "meta", []byte("enc"), 1, now, now))

	sec, err := store.GetByID(context.Background(), id, userID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if sec.ID != id || sec.Name != "note" {
		t.Fatalf("unexpected secret: %+v", sec)
	}
}

func TestSecretStoreGetByIDNotFound(t *testing.T) {
	mock := newMockPool(t)
	store := newSecretStoreFromQuerier(mock)

	id, userID := uuid.New(), uuid.New()
	mock.ExpectQuery(`SELECT id, user_id, type, name, metadata, data, version, updated_at, created_at`).
		WithArgs(id, userID).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "user_id", "type", "name", "metadata", "data", "version", "updated_at", "created_at",
		}))

	_, err := store.GetByID(context.Background(), id, userID)
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestSecretStoreList(t *testing.T) {
	mock := newMockPool(t)
	store := newSecretStoreFromQuerier(mock)

	userID := uuid.New()
	id1, id2 := uuid.New(), uuid.New()
	now := time.Now()

	mock.ExpectQuery(`SELECT id, user_id, type, name, metadata, data, version, updated_at, created_at`).
		WithArgs(userID, pgxmock.AnyArg()).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "user_id", "type", "name", "metadata", "data", "version", "updated_at", "created_at",
		}).
			AddRow(id1, userID, domain.SecretTypeText, "a", "", []byte("enc1"), 1, now, now).
			AddRow(id2, userID, domain.SecretTypeCard, "b", "", []byte("enc2"), 2, now, now))

	var list []*domain.Secret
	for sec, err := range store.List(context.Background(), userID, time.Time{}) {
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		list = append(list, sec)
	}
	if len(list) != 2 {
		t.Fatalf("len: got %d, want 2", len(list))
	}
	if list[0].ID != id1 || list[1].ID != id2 {
		t.Fatal("unexpected IDs in list")
	}
}

func TestSecretStoreListEmpty(t *testing.T) {
	mock := newMockPool(t)
	store := newSecretStoreFromQuerier(mock)

	userID := uuid.New()
	mock.ExpectQuery(`SELECT id, user_id, type, name, metadata, data, version, updated_at, created_at`).
		WithArgs(userID, pgxmock.AnyArg()).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "user_id", "type", "name", "metadata", "data", "version", "updated_at", "created_at",
		}))

	var list []*domain.Secret
	for sec, err := range store.List(context.Background(), userID, time.Time{}) {
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		list = append(list, sec)
	}
	if len(list) != 0 {
		t.Fatalf("expected empty list, got %d", len(list))
	}
}

func TestSecretStoreUpdate(t *testing.T) {
	mock := newMockPool(t)
	store := newSecretStoreFromQuerier(mock)

	id, userID := uuid.New(), uuid.New()
	mock.ExpectExec(`UPDATE secrets`).
		WithArgs("new", "meta", pgxmock.AnyArg(), id, userID).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	sec := &domain.Secret{ID: id, UserID: userID, Name: "new", Metadata: "meta", Data: []byte("enc")}
	if err := store.Update(context.Background(), sec); err != nil {
		t.Fatalf("Update: %v", err)
	}
}

func TestSecretStoreUpdateNotFound(t *testing.T) {
	mock := newMockPool(t)
	store := newSecretStoreFromQuerier(mock)

	id, userID := uuid.New(), uuid.New()
	mock.ExpectExec(`UPDATE secrets`).
		WithArgs(pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), id, userID).
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))

	sec := &domain.Secret{ID: id, UserID: userID}
	err := store.Update(context.Background(), sec)
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestSecretStoreDelete(t *testing.T) {
	mock := newMockPool(t)
	store := newSecretStoreFromQuerier(mock)

	id, userID := uuid.New(), uuid.New()
	mock.ExpectExec(`DELETE FROM secrets`).
		WithArgs(id, userID).
		WillReturnResult(pgxmock.NewResult("DELETE", 1))

	if err := store.Delete(context.Background(), id, userID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

func TestSecretStoreDeleteNotFound(t *testing.T) {
	mock := newMockPool(t)
	store := newSecretStoreFromQuerier(mock)

	id, userID := uuid.New(), uuid.New()
	mock.ExpectExec(`DELETE FROM secrets`).
		WithArgs(id, userID).
		WillReturnResult(pgxmock.NewResult("DELETE", 0))

	err := store.Delete(context.Background(), id, userID)
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestSecretStoreDeleteDBError(t *testing.T) {
	mock := newMockPool(t)
	store := newSecretStoreFromQuerier(mock)

	id, userID := uuid.New(), uuid.New()
	mock.ExpectExec(`DELETE FROM secrets`).
		WithArgs(id, userID).
		WillReturnError(&pgconn.PgError{Code: "08006"})

	if err := store.Delete(context.Background(), id, userID); err == nil {
		t.Fatal("expected error on DB failure")
	}
}
