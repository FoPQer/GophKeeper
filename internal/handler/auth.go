package handler

import (
	"errors"
	"net/http"

	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/labstack/echo/v4"
)

// registerRequest holds credentials for registration or login.
type registerRequest struct {
	// Login is the unique user login.
	Login string `json:"login" example:"alice"`
	// Password is the user password (at least one character).
	Password string `json:"password" example:"s3cr3t"`
}

// authResponse holds the JWT token issued after successful authentication.
type authResponse struct {
	// Token is a signed JWT valid for 24 hours.
	Token string `json:"token" example:"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."`
}

// Register godoc
//
//	@Summary		Register a new user
//	@Description	Creates an account and returns a JWT token. The login must be unique.
//	@Tags			auth
//	@Accept			json
//	@Produce		json
//	@Param			body	body		registerRequest	true	"Credentials"
//	@Success		201		{object}	authResponse	"Token issued"
//	@Failure		400		{object}	echo.HTTPError	"Empty fields"
//	@Failure		409		{object}	echo.HTTPError	"Login already taken"
//	@Failure		500		{object}	echo.HTTPError	"Internal error"
//	@Router			/auth/register [post]
func (h *Handler) Register(c echo.Context) error {
	var req registerRequest
	if err := c.Bind(&req); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid body")
	}
	if req.Login == "" || req.Password == "" {
		return echo.NewHTTPError(http.StatusBadRequest, "login and password required")
	}
	token, err := h.auth.Register(c.Request().Context(), req.Login, req.Password)
	if errors.Is(err, domain.ErrConflict) {
		return echo.NewHTTPError(http.StatusConflict, "login already taken")
	}
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, err.Error())
	}
	return c.JSON(http.StatusCreated, authResponse{Token: token})
}

// Login godoc
//
//	@Summary		Authenticate a user
//	@Description	Validates credentials and returns a JWT token.
//	@Tags			auth
//	@Accept			json
//	@Produce		json
//	@Param			body	body		registerRequest	true	"Credentials"
//	@Success		200		{object}	authResponse	"Token issued"
//	@Failure		400		{object}	echo.HTTPError	"Malformed request body"
//	@Failure		401		{object}	echo.HTTPError	"Invalid login or password"
//	@Failure		500		{object}	echo.HTTPError	"Internal error"
//	@Router			/auth/login [post]
func (h *Handler) Login(c echo.Context) error {
	var req registerRequest
	if err := c.Bind(&req); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid body")
	}
	token, err := h.auth.Login(c.Request().Context(), req.Login, req.Password)
	if errors.Is(err, domain.ErrUnauthorized) {
		return echo.NewHTTPError(http.StatusUnauthorized, "invalid credentials")
	}
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, err.Error())
	}
	return c.JSON(http.StatusOK, authResponse{Token: token})
}
