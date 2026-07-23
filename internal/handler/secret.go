package handler

import (
	"errors"
	"net/http"
	"time"

	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

// createSecretRequest is the request body for creating a secret.
type createSecretRequest struct {
	// Type is the secret kind: login_password, text, binary, or bank_card.
	Type domain.SecretType `json:"type" example:"text"`
	// Name is the secret name (required).
	Name string `json:"name" example:"GitHub token"`
	// Metadata is arbitrary plaintext metadata.
	Metadata string `json:"metadata,omitempty" example:"created for CI"`
	// Data is the secret payload (base64-encoded in JSON).
	Data []byte `json:"data"`
}

// updateSecretRequest is the request body for updating a secret.
type updateSecretRequest struct {
	// Name is the new secret name.
	Name string `json:"name" example:"GitHub token v2"`
	// Metadata is the updated metadata.
	Metadata string `json:"metadata,omitempty" example:"rotated 2026-01"`
	// Data is the new secret payload.
	Data []byte `json:"data"`
}

// secretResponse describes a secret in the server response.
type secretResponse struct {
	// ID is the unique secret identifier.
	ID uuid.UUID `json:"id" example:"550e8400-e29b-41d4-a716-446655440000"`
	// Type is the secret kind.
	Type domain.SecretType `json:"type" example:"text"`
	// Name is the secret name.
	Name string `json:"name" example:"GitHub token"`
	// Metadata is arbitrary plaintext metadata.
	Metadata string `json:"metadata,omitempty" example:"created for CI"`
	// Data is the secret payload (base64-encoded in JSON).
	Data []byte `json:"data"`
	// Version is a monotonically increasing counter incremented on every update.
	Version int `json:"version" example:"1"`
	// UpdatedAt is the time of the last update (RFC3339).
	UpdatedAt time.Time `json:"updated_at"`
	// CreatedAt is the creation time (RFC3339).
	CreatedAt time.Time `json:"created_at"`
}

func toResponse(s *domain.Secret) secretResponse {
	return secretResponse{
		ID:        s.ID,
		Type:      s.Type,
		Name:      s.Name,
		Metadata:  s.Metadata,
		Data:      s.Data,
		Version:   s.Version,
		UpdatedAt: s.UpdatedAt,
		CreatedAt: s.CreatedAt,
	}
}

// CreateSecret godoc
//
//	@Summary		Create a secret
//	@Description	Creates a new encrypted secret for the authenticated user.
//	@Tags			secrets
//	@Security		BearerAuth
//	@Accept			json
//	@Produce		json
//	@Param			body	body		createSecretRequest	true	"Secret data"
//	@Success		201		{object}	secretResponse		"Secret created"
//	@Failure		400		{object}	echo.HTTPError		"Malformed body or missing required fields"
//	@Failure		401		{object}	echo.HTTPError		"Authentication required"
//	@Failure		500		{object}	echo.HTTPError		"Internal error"
//	@Router			/secrets [post]
func (h *Handler) CreateSecret(c echo.Context) error {
	var req createSecretRequest
	if err := c.Bind(&req); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid body")
	}
	if req.Name == "" || req.Type == "" {
		return echo.NewHTTPError(http.StatusBadRequest, "name and type required")
	}
	userID, err := userIDFrom(c)
	if err != nil {
		return err
	}
	sec, err := h.secrets.Create(c.Request().Context(), userID, req.Type, req.Name, req.Metadata, req.Data)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, err.Error())
	}
	return c.JSON(http.StatusCreated, toResponse(sec))
}

// ListSecrets godoc
//
//	@Summary		List secrets
//	@Description	Returns all secrets for the authenticated user. The optional since parameter enables incremental sync by returning only secrets updated after the given timestamp.
//	@Tags			secrets
//	@Security		BearerAuth
//	@Produce		json
//	@Param			since	query		string			false	"Return only secrets updated after this moment (RFC3339)"	example("2026-01-01T00:00:00Z")
//	@Success		200		{array}		secretResponse	"Secret list"
//	@Failure		400		{object}	echo.HTTPError	"Invalid since format"
//	@Failure		401		{object}	echo.HTTPError	"Authentication required"
//	@Failure		500		{object}	echo.HTTPError	"Internal error"
//	@Router			/secrets [get]
func (h *Handler) ListSecrets(c echo.Context) error {
	var since time.Time
	if raw := c.QueryParam("since"); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid since format, use RFC3339")
		}
		since = t
	}
	userID, err := userIDFrom(c)
	if err != nil {
		return err
	}
	resp := make([]secretResponse, 0)
	for sec, err := range h.secrets.List(c.Request().Context(), userID, since) {
		if err != nil {
			return echo.NewHTTPError(http.StatusInternalServerError, err.Error())
		}
		resp = append(resp, toResponse(sec))
	}
	return c.JSON(http.StatusOK, resp)
}

// GetSecret godoc
//
//	@Summary		Get a secret by ID
//	@Description	Returns the decrypted secret belonging to the authenticated user.
//	@Tags			secrets
//	@Security		BearerAuth
//	@Produce		json
//	@Param			id	path		string			true	"Secret UUID"	example("550e8400-e29b-41d4-a716-446655440000")
//	@Success		200	{object}	secretResponse	"Secret data"
//	@Failure		400	{object}	echo.HTTPError	"Invalid UUID"
//	@Failure		401	{object}	echo.HTTPError	"Authentication required"
//	@Failure		404	{object}	echo.HTTPError	"Secret not found"
//	@Failure		500	{object}	echo.HTTPError	"Internal error"
//	@Router			/secrets/{id} [get]
func (h *Handler) GetSecret(c echo.Context) error {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid id")
	}
	userID, err := userIDFrom(c)
	if err != nil {
		return err
	}
	sec, err := h.secrets.GetByID(c.Request().Context(), id, userID)
	if errors.Is(err, domain.ErrNotFound) {
		return echo.NewHTTPError(http.StatusNotFound, "secret not found")
	}
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, err.Error())
	}
	return c.JSON(http.StatusOK, toResponse(sec))
}

// UpdateSecret godoc
//
//	@Summary		Update a secret
//	@Description	Updates secret contents. The version counter is incremented automatically.
//	@Tags			secrets
//	@Security		BearerAuth
//	@Accept			json
//	@Param			id		path	string				true	"Secret UUID"
//	@Param			body	body	updateSecretRequest	true	"New secret data"
//	@Success		204		"Updated"
//	@Failure		400		{object}	echo.HTTPError	"Malformed request"
//	@Failure		401		{object}	echo.HTTPError	"Authentication required"
//	@Failure		404		{object}	echo.HTTPError	"Secret not found"
//	@Failure		500		{object}	echo.HTTPError	"Internal error"
//	@Router			/secrets/{id} [put]
func (h *Handler) UpdateSecret(c echo.Context) error {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid id")
	}
	var req updateSecretRequest
	if err = c.Bind(&req); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid body")
	}
	userID, err := userIDFrom(c)
	if err != nil {
		return err
	}
	if err = h.secrets.Update(c.Request().Context(), id, userID, req.Name, req.Metadata, req.Data); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return echo.NewHTTPError(http.StatusNotFound, "secret not found")
		}
		return echo.NewHTTPError(http.StatusInternalServerError, err.Error())
	}
	return c.NoContent(http.StatusNoContent)
}

// DeleteSecret godoc
//
//	@Summary		Delete a secret
//	@Description	Permanently deletes a user's secret.
//	@Tags			secrets
//	@Security		BearerAuth
//	@Param			id	path	string	true	"Secret UUID"
//	@Success		204	"Deleted"
//	@Failure		400	{object}	echo.HTTPError	"Invalid UUID"
//	@Failure		401	{object}	echo.HTTPError	"Authentication required"
//	@Failure		404	{object}	echo.HTTPError	"Secret not found"
//	@Failure		500	{object}	echo.HTTPError	"Internal error"
//	@Router			/secrets/{id} [delete]
func (h *Handler) DeleteSecret(c echo.Context) error {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid id")
	}
	userID, err := userIDFrom(c)
	if err != nil {
		return err
	}
	if err = h.secrets.Delete(c.Request().Context(), id, userID); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return echo.NewHTTPError(http.StatusNotFound, "secret not found")
		}
		return echo.NewHTTPError(http.StatusInternalServerError, err.Error())
	}
	return c.NoContent(http.StatusNoContent)
}
