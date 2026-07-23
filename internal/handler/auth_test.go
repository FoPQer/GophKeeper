package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/FopQer/GophKeeper/internal/domain"
)

func TestRegisterSuccess(t *testing.T) {
	e := newEcho()
	h := newHandler(&mockAuthService{}, &mockSecretService{})

	rec := postJSON(e, h.Register, jsonBody(map[string]string{"login": "alice", "password": "pass"}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status: got %d, want 201; body: %s", rec.Code, rec.Body)
	}
	var resp map[string]string
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp["token"] == "" {
		t.Fatal("expected token in response")
	}
}

func TestRegisterConflict(t *testing.T) {
	auth := &mockAuthService{
		registerFn: func(_ context.Context, _, _ string) (string, error) {
			return "", domain.ErrConflict
		},
	}
	e := newEcho()
	h := newHandler(auth, &mockSecretService{})

	rec := postJSON(e, h.Register, jsonBody(map[string]string{"login": "alice", "password": "pass"}))
	if rec.Code != http.StatusConflict {
		t.Fatalf("status: got %d, want 409", rec.Code)
	}
}

func TestRegisterEmptyFields(t *testing.T) {
	e := newEcho()
	h := newHandler(&mockAuthService{}, &mockSecretService{})

	for _, body := range []string{
		jsonBody(map[string]string{"login": "", "password": "p"}),
		jsonBody(map[string]string{"login": "l", "password": ""}),
		`{}`,
	} {
		rec := postJSON(e, h.Register, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for body %s, got %d", body, rec.Code)
		}
	}
}

func TestRegisterInvalidJSON(t *testing.T) {
	e := newEcho()
	h := newHandler(&mockAuthService{}, &mockSecretService{})
	rec := postJSON(e, h.Register, `not-json`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestLoginSuccess(t *testing.T) {
	e := newEcho()
	h := newHandler(&mockAuthService{}, &mockSecretService{})

	rec := postJSON(e, h.Login, jsonBody(map[string]string{"login": "alice", "password": "pass"}))
	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200; body: %s", rec.Code, rec.Body)
	}
}

func TestLoginUnauthorized(t *testing.T) {
	auth := &mockAuthService{
		loginFn: func(_ context.Context, _, _ string) (string, error) {
			return "", domain.ErrUnauthorized
		},
	}
	e := newEcho()
	h := newHandler(auth, &mockSecretService{})

	rec := postJSON(e, h.Login, jsonBody(map[string]string{"login": "alice", "password": "wrong"}))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status: got %d, want 401", rec.Code)
	}
}
