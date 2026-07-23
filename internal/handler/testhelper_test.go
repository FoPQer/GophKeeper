package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/FopQer/GophKeeper/internal/handler"
	jwtpkg "github.com/FopQer/GophKeeper/pkg/jwt"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

var testJWTSecret = bytes.Repeat([]byte{0xCC}, 32)

// --- service mocks ---

type mockAuthService struct {
	registerFn func(ctx context.Context, login, password string) (string, error)
	loginFn    func(ctx context.Context, login, password string) (string, error)
}

func (m *mockAuthService) Register(ctx context.Context, login, password string) (string, error) {
	if m.registerFn != nil {
		return m.registerFn(ctx, login, password)
	}
	return "token", nil
}

func (m *mockAuthService) Login(ctx context.Context, login, password string) (string, error) {
	if m.loginFn != nil {
		return m.loginFn(ctx, login, password)
	}
	return "token", nil
}

type mockSecretService struct {
	createFn  func(ctx context.Context, userID uuid.UUID, typ domain.SecretType, name, meta string, data []byte) (*domain.Secret, error)
	getByIDFn func(ctx context.Context, id, userID uuid.UUID) (*domain.Secret, error)
	listFn    func(ctx context.Context, userID uuid.UUID, since time.Time) iter.Seq2[*domain.Secret, error]
	updateFn  func(ctx context.Context, id, userID uuid.UUID, name, meta string, data []byte) error
	deleteFn  func(ctx context.Context, id, userID uuid.UUID) error
}

func (m *mockSecretService) Create(ctx context.Context, userID uuid.UUID, typ domain.SecretType, name, meta string, data []byte) (*domain.Secret, error) {
	if m.createFn != nil {
		return m.createFn(ctx, userID, typ, name, meta, data)
	}
	return &domain.Secret{ID: uuid.New(), Type: typ, Name: name}, nil
}

func (m *mockSecretService) GetByID(ctx context.Context, id, userID uuid.UUID) (*domain.Secret, error) {
	if m.getByIDFn != nil {
		return m.getByIDFn(ctx, id, userID)
	}
	return nil, domain.ErrNotFound
}

func (m *mockSecretService) List(ctx context.Context, userID uuid.UUID, since time.Time) iter.Seq2[*domain.Secret, error] {
	if m.listFn != nil {
		return m.listFn(ctx, userID, since)
	}
	return func(yield func(*domain.Secret, error) bool) {}
}

func (m *mockSecretService) Update(ctx context.Context, id, userID uuid.UUID, name, meta string, data []byte) error {
	if m.updateFn != nil {
		return m.updateFn(ctx, id, userID, name, meta, data)
	}
	return nil
}

func (m *mockSecretService) Delete(ctx context.Context, id, userID uuid.UUID) error {
	if m.deleteFn != nil {
		return m.deleteFn(ctx, id, userID)
	}
	return nil
}

// --- helpers ---

func newEcho() *echo.Echo {
	return echo.New()
}

func newHandler(auth *mockAuthService, sec *mockSecretService) *handler.Handler {
	return handler.New(auth, sec, testJWTSecret)
}

func jsonBody(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func postJSON(e *echo.Echo, h echo.HandlerFunc, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	if err := h(c); err != nil {
		e.HTTPErrorHandler(err, c)
	}
	return rec
}

func bearerToken(userID uuid.UUID) string {
	tok, _ := jwtpkg.Issue(testJWTSecret, userID)
	return "Bearer " + tok
}
