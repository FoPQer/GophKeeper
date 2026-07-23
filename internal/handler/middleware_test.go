package handler_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	jwtpkg "github.com/FopQer/GophKeeper/pkg/jwt"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

func applyMiddleware(e *echo.Echo, mw echo.MiddlewareFunc, authHeader string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	next := func(c echo.Context) error {
		return c.String(http.StatusOK, "ok")
	}
	if err := mw(next)(c); err != nil {
		e.HTTPErrorHandler(err, c)
	}
	return rec
}

func TestRequireAuthNoToken(t *testing.T) {
	e := newEcho()
	h := newHandler(&mockAuthService{}, &mockSecretService{})
	rec := applyMiddleware(e, h.RequireAuth, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestRequireAuthInvalidToken(t *testing.T) {
	e := newEcho()
	h := newHandler(&mockAuthService{}, &mockSecretService{})
	rec := applyMiddleware(e, h.RequireAuth, "Bearer invalid.token.here")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestRequireAuthMissingBearerPrefix(t *testing.T) {
	e := newEcho()
	h := newHandler(&mockAuthService{}, &mockSecretService{})
	tok, _ := jwtpkg.Issue(testJWTSecret, uuid.New())
	rec := applyMiddleware(e, h.RequireAuth, tok) // without "Bearer " prefix
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestRequireAuthValidToken(t *testing.T) {
	e := newEcho()
	h := newHandler(&mockAuthService{}, &mockSecretService{})
	rec := applyMiddleware(e, h.RequireAuth, bearerToken(uuid.New()))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}
