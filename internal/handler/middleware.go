package handler

import (
	"net/http"
	"strings"

	jwtpkg "github.com/FopQer/GophKeeper/pkg/jwt"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

type contextKey string

// userIDKey is the echo.Context key for storing the authenticated user UUID.
const userIDKey contextKey = "userID"

// RequireAuth is middleware that verifies the Bearer token from the Authorization header.
// On success it writes the user UUID into the request context.
func (h *Handler) RequireAuth(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		header := c.Request().Header.Get("Authorization")
		token, ok := strings.CutPrefix(header, "Bearer ")
		if !ok || token == "" {
			return echo.NewHTTPError(http.StatusUnauthorized, "missing token")
		}
		claims, err := jwtpkg.Verify(h.jwtSecret, token)
		if err != nil {
			return echo.NewHTTPError(http.StatusUnauthorized, "invalid token")
		}
		c.Set(string(userIDKey), claims.UserID)
		return next(c)
	}
}

// userIDFrom extracts the authenticated user UUID from the request context.
// Returns an internal server error if the value is missing (indicates a missing RequireAuth middleware).
func userIDFrom(c echo.Context) (uuid.UUID, error) {
	id, ok := c.Get(string(userIDKey)).(uuid.UUID)
	if !ok {
		return uuid.Nil, echo.NewHTTPError(http.StatusInternalServerError, "missing user context")
	}
	return id, nil
}
