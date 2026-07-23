// Package apiclient provides an HTTP client for interacting with the GophKeeper server.
package apiclient

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/google/uuid"
)

// Client performs HTTP requests to the GophKeeper server.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// New creates a Client with the given server base URL.
func New(baseURL string) *Client {
	return &Client{
		base: baseURL,
		http: &http.Client{Timeout: 15 * time.Second},
	}
}

// SetToken sets the Bearer token for authenticated requests.
func (c *Client) SetToken(token string) {
	c.token = token
}

// AuthResponse holds the JWT token returned by the server on authentication.
type AuthResponse struct {
	// Token is the signed JWT for use in subsequent requests.
	Token string `json:"token"`
}

// SecretResponse holds secret data returned by the server.
type SecretResponse struct {
	// ID is the unique secret identifier.
	ID uuid.UUID `json:"id"`
	// Type is the secret kind (login_password, text, binary, card).
	Type domain.SecretType `json:"type"`
	// Name is the human-readable secret name.
	Name string `json:"name"`
	// Metadata is arbitrary plaintext metadata.
	Metadata string `json:"metadata,omitempty"`
	// Data is the decrypted secret payload.
	Data []byte `json:"data"`
	// Version is the secret version for sync conflict resolution.
	Version int `json:"version"`
	// UpdatedAt is the time of the last modification.
	UpdatedAt time.Time `json:"updated_at"`
	// CreatedAt is the creation time.
	CreatedAt time.Time `json:"created_at"`
}

// Register registers a new user and returns a JWT.
func (c *Client) Register(login, password string) (string, error) {
	return c.authRequest("/api/v1/auth/register", login, password, http.StatusCreated)
}

// Login authenticates a user and returns a JWT.
func (c *Client) Login(login, password string) (string, error) {
	return c.authRequest("/api/v1/auth/login", login, password, http.StatusOK)
}

func (c *Client) authRequest(path, login, password string, wantStatus int) (string, error) {
	body := map[string]string{"login": login, "password": password}
	resp, err := c.post(path, body)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if err = checkStatus(resp, wantStatus); err != nil {
		return "", err
	}
	var ar AuthResponse
	if err = json.NewDecoder(resp.Body).Decode(&ar); err != nil {
		return "", fmt.Errorf("decode: %w", err)
	}
	return ar.Token, nil
}

// CreateSecret creates a new secret on the server.
func (c *Client) CreateSecret(typ domain.SecretType, name, metadata string, data []byte) (*SecretResponse, error) {
	body := map[string]any{
		"type":     typ,
		"name":     name,
		"metadata": metadata,
		"data":     data,
	}
	resp, err := c.post("/api/v1/secrets", body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err = checkStatus(resp, http.StatusCreated); err != nil {
		return nil, err
	}
	var sr SecretResponse
	if err = json.NewDecoder(resp.Body).Decode(&sr); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return &sr, nil
}

// ListSecrets returns the list of secrets; since is a UTC timestamp for incremental sync (zero = all).
func (c *Client) ListSecrets(since time.Time) ([]SecretResponse, error) {
	url := c.base + "/api/v1/secrets"
	if !since.IsZero() {
		url += "?since=" + since.UTC().Format(time.RFC3339)
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("new request: %w", err)
	}
	c.setAuth(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	if err = checkStatus(resp, http.StatusOK); err != nil {
		return nil, err
	}
	var secrets []SecretResponse
	if err = json.NewDecoder(resp.Body).Decode(&secrets); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return secrets, nil
}

// GetSecret returns a secret by UUID.
func (c *Client) GetSecret(id uuid.UUID) (*SecretResponse, error) {
	url := c.base + "/api/v1/secrets/" + id.String()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("new request: %w", err)
	}
	c.setAuth(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	if err = checkStatus(resp, http.StatusOK); err != nil {
		return nil, err
	}
	var sr SecretResponse
	if err = json.NewDecoder(resp.Body).Decode(&sr); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return &sr, nil
}

// UpdateSecret updates secret fields.
func (c *Client) UpdateSecret(id uuid.UUID, name, metadata string, data []byte) error {
	body := map[string]any{"name": name, "metadata": metadata, "data": data}
	b, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	url := c.base + "/api/v1/secrets/" + id.String()
	req, err := http.NewRequest(http.MethodPut, url, bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	c.setAuth(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("PUT %s: %w", url, err)
	}
	defer resp.Body.Close()
	return checkStatus(resp, http.StatusNoContent)
}

// DeleteSecret deletes a secret by UUID.
func (c *Client) DeleteSecret(id uuid.UUID) error {
	url := c.base + "/api/v1/secrets/" + id.String()
	req, err := http.NewRequest(http.MethodDelete, url, nil)
	if err != nil {
		return fmt.Errorf("new request: %w", err)
	}
	c.setAuth(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("DELETE %s: %w", url, err)
	}
	defer resp.Body.Close()
	return checkStatus(resp, http.StatusNoContent)
}

func (c *Client) post(path string, body any) (*http.Response, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, c.base+path, bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	c.setAuth(req)
	return c.http.Do(req)
}

func (c *Client) setAuth(req *http.Request) {
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
}

func checkStatus(resp *http.Response, want int) error {
	if resp.StatusCode == want {
		return nil
	}
	body, _ := io.ReadAll(resp.Body)
	return fmt.Errorf("server returned %d: %s", resp.StatusCode, string(body))
}
