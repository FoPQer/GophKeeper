package handler_test

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

// authRequest performs a request with a Bearer token for the given userID.
func authRequest(e *echo.Echo, method, path, body string, userID uuid.UUID, h echo.HandlerFunc, params map[string]string) *httptest.ResponseRecorder {
	var bodyReader *strings.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	} else {
		bodyReader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, bodyReader)
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	req.Header.Set("Authorization", bearerToken(userID))
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	for k, v := range params {
		c.SetParamNames(k)
		c.SetParamValues(v)
	}
	c.Set("userID", userID)
	if err := h(c); err != nil {
		e.HTTPErrorHandler(err, c)
	}
	return rec
}

func TestCreateSecretSuccess(t *testing.T) {
	sec := &mockSecretService{}
	e := newEcho()
	h := newHandler(&mockAuthService{}, sec)
	userID := uuid.New()

	body := jsonBody(map[string]any{
		"type": domain.SecretTypeText,
		"name": "my note",
		"data": []byte("hello"),
	})
	rec := authRequest(e, http.MethodPost, "/secrets", body, userID, h.CreateSecret, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status: got %d, want 201; body: %s", rec.Code, rec.Body)
	}
}

func TestCreateSecretMissingFields(t *testing.T) {
	e := newEcho()
	h := newHandler(&mockAuthService{}, &mockSecretService{})
	userID := uuid.New()

	rec := authRequest(e, http.MethodPost, "/secrets",
		jsonBody(map[string]string{"name": ""}),
		userID, h.CreateSecret, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestListSecretsEmpty(t *testing.T) {
	sec := &mockSecretService{
		listFn: func(_ context.Context, _ uuid.UUID, _ time.Time) iter.Seq2[*domain.Secret, error] {
			return func(yield func(*domain.Secret, error) bool) {}
		},
	}
	e := newEcho()
	h := newHandler(&mockAuthService{}, sec)
	userID := uuid.New()

	rec := authRequest(e, http.MethodGet, "/secrets", "", userID, h.ListSecrets, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", rec.Code)
	}
	var list []any
	json.NewDecoder(rec.Body).Decode(&list)
	if len(list) != 0 {
		t.Fatalf("expected empty array, got %v", list)
	}
}

func TestListSecretsWithSince(t *testing.T) {
	var gotSince time.Time
	sec := &mockSecretService{
		listFn: func(_ context.Context, _ uuid.UUID, since time.Time) iter.Seq2[*domain.Secret, error] {
			gotSince = since
			return func(yield func(*domain.Secret, error) bool) {}
		},
	}
	e := newEcho()
	h := newHandler(&mockAuthService{}, sec)
	userID := uuid.New()

	sinceVal := "2025-01-01T00:00:00Z"
	req := httptest.NewRequest(http.MethodGet, "/secrets?since="+sinceVal, nil)
	req.Header.Set("Authorization", bearerToken(userID))
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.Set("userID", userID)
	if err := h.ListSecrets(c); err != nil {
		e.HTTPErrorHandler(err, c)
	}

	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", rec.Code)
	}
	want, _ := time.Parse(time.RFC3339, sinceVal)
	if !gotSince.Equal(want) {
		t.Fatalf("since: got %v, want %v", gotSince, want)
	}
}

func TestListSecretsInvalidSince(t *testing.T) {
	e := newEcho()
	h := newHandler(&mockAuthService{}, &mockSecretService{})
	userID := uuid.New()

	req := httptest.NewRequest(http.MethodGet, "/secrets?since=not-a-date", nil)
	req.Header.Set("Authorization", bearerToken(userID))
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.Set("userID", userID)
	if err := h.ListSecrets(c); err != nil {
		e.HTTPErrorHandler(err, c)
	}

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestGetSecretFound(t *testing.T) {
	id := uuid.New()
	sec := &mockSecretService{
		getByIDFn: func(_ context.Context, rid, _ uuid.UUID) (*domain.Secret, error) {
			return &domain.Secret{ID: rid, Type: domain.SecretTypeText}, nil
		},
	}
	e := newEcho()
	h := newHandler(&mockAuthService{}, sec)

	rec := authRequest(e, http.MethodGet, fmt.Sprintf("/secrets/%s", id),
		"", uuid.New(), h.GetSecret, map[string]string{"id": id.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200; body: %s", rec.Code, rec.Body)
	}
}

func TestGetSecretNotFound(t *testing.T) {
	e := newEcho()
	h := newHandler(&mockAuthService{}, &mockSecretService{})
	id := uuid.New()

	rec := authRequest(e, http.MethodGet, "/secrets/"+id.String(),
		"", uuid.New(), h.GetSecret, map[string]string{"id": id.String()})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status: got %d, want 404", rec.Code)
	}
}

func TestGetSecretInvalidID(t *testing.T) {
	e := newEcho()
	h := newHandler(&mockAuthService{}, &mockSecretService{})

	rec := authRequest(e, http.MethodGet, "/secrets/bad-id",
		"", uuid.New(), h.GetSecret, map[string]string{"id": "not-a-uuid"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestUpdateSecretSuccess(t *testing.T) {
	id := uuid.New()
	e := newEcho()
	h := newHandler(&mockAuthService{}, &mockSecretService{})

	body := jsonBody(map[string]any{"name": "new", "data": []byte("x")})
	rec := authRequest(e, http.MethodPut, "/secrets/"+id.String(),
		body, uuid.New(), h.UpdateSecret, map[string]string{"id": id.String()})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status: got %d, want 204", rec.Code)
	}
}

func TestUpdateSecretNotFound(t *testing.T) {
	id := uuid.New()
	sec := &mockSecretService{
		updateFn: func(_ context.Context, _, _ uuid.UUID, _, _ string, _ []byte) error {
			return domain.ErrNotFound
		},
	}
	e := newEcho()
	h := newHandler(&mockAuthService{}, sec)

	body := jsonBody(map[string]any{"name": "x", "data": []byte("x")})
	rec := authRequest(e, http.MethodPut, "/secrets/"+id.String(),
		body, uuid.New(), h.UpdateSecret, map[string]string{"id": id.String()})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status: got %d, want 404", rec.Code)
	}
}

func TestDeleteSecretSuccess(t *testing.T) {
	id := uuid.New()
	e := newEcho()
	h := newHandler(&mockAuthService{}, &mockSecretService{})

	rec := authRequest(e, http.MethodDelete, "/secrets/"+id.String(),
		"", uuid.New(), h.DeleteSecret, map[string]string{"id": id.String()})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status: got %d, want 204", rec.Code)
	}
}

func TestDeleteSecretNotFound(t *testing.T) {
	id := uuid.New()
	sec := &mockSecretService{
		deleteFn: func(_ context.Context, _, _ uuid.UUID) error {
			return domain.ErrNotFound
		},
	}
	e := newEcho()
	h := newHandler(&mockAuthService{}, sec)

	rec := authRequest(e, http.MethodDelete, "/secrets/"+id.String(),
		"", uuid.New(), h.DeleteSecret, map[string]string{"id": id.String()})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status: got %d, want 404", rec.Code)
	}
}
