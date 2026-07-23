package apiclient_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/FopQer/GophKeeper/internal/client/apiclient"
	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/google/uuid"
)

// newServer starts a test HTTP server with the given handler.
// Returns the server and a Client configured to its address.
func newServer(t *testing.T, mux *http.ServeMux) (*httptest.Server, *apiclient.Client) {
	t.Helper()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, apiclient.New(srv.URL)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func TestRegisterSuccess(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/auth/register", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]string{"token": "jwt-token"})
	})

	_, c := newServer(t, mux)
	token, err := c.Register("alice", "pass")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if token != "jwt-token" {
		t.Fatalf("token: got %q", token)
	}
}

func TestRegisterServerError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/auth/register", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
	})

	_, c := newServer(t, mux)
	_, err := c.Register("alice", "pass")
	if err == nil {
		t.Fatal("expected error on 409")
	}
}

func TestLoginSuccess(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"token": "login-token"})
	})

	_, c := newServer(t, mux)
	token, err := c.Login("alice", "pass")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if token != "login-token" {
		t.Fatalf("token: got %q", token)
	}
}

func TestLoginUnauthorized(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})

	_, c := newServer(t, mux)
	_, err := c.Login("alice", "wrong")
	if err == nil {
		t.Fatal("expected error on 401")
	}
}

func TestSetTokenSentInHeader(t *testing.T) {
	var gotAuth string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		writeJSON(w, http.StatusOK, []any{})
	})

	_, c := newServer(t, mux)
	c.SetToken("my-jwt")
	c.ListSecrets(time.Time{}) //nolint:errcheck

	if gotAuth != "Bearer my-jwt" {
		t.Fatalf("Authorization header: got %q, want %q", gotAuth, "Bearer my-jwt")
	}
}

func TestCreateSecretSuccess(t *testing.T) {
	id := uuid.New()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusCreated, apiclient.SecretResponse{
			ID:   id,
			Type: domain.SecretTypeText,
			Name: "note",
		})
	})

	_, c := newServer(t, mux)
	c.SetToken("tok")
	sec, err := c.CreateSecret(domain.SecretTypeText, "note", "", []byte("hello"))
	if err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
	if sec.ID != id {
		t.Fatalf("ID: got %v, want %v", sec.ID, id)
	}
}

func TestListSecretsSuccess(t *testing.T) {
	id1, id2 := uuid.New(), uuid.New()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, []apiclient.SecretResponse{
			{ID: id1, Name: "a"},
			{ID: id2, Name: "b"},
		})
	})

	_, c := newServer(t, mux)
	list, err := c.ListSecrets(time.Time{})
	if err != nil {
		t.Fatalf("ListSecrets: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("len: got %d, want 2", len(list))
	}
	if list[0].ID != id1 || list[1].ID != id2 {
		t.Fatal("unexpected IDs in list")
	}
}

func TestListSecretsWithSinceSentInURL(t *testing.T) {
	var gotQuery string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		writeJSON(w, http.StatusOK, []any{})
	})

	_, c := newServer(t, mux)
	since := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	c.ListSecrets(since) //nolint:errcheck

	if gotQuery == "" {
		t.Fatal("expected since query param to be set")
	}
}

func TestGetSecretSuccess(t *testing.T) {
	id := uuid.New()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/secrets/"+id.String(), func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, apiclient.SecretResponse{ID: id, Data: []byte("secret")})
	})

	_, c := newServer(t, mux)
	sec, err := c.GetSecret(id)
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if string(sec.Data) != "secret" {
		t.Fatalf("data: got %q", sec.Data)
	}
}

func TestGetSecretNotFound(t *testing.T) {
	id := uuid.New()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/secrets/"+id.String(), func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	_, c := newServer(t, mux)
	_, err := c.GetSecret(id)
	if err == nil {
		t.Fatal("expected error on 404")
	}
}

func TestUpdateSecretSuccess(t *testing.T) {
	id := uuid.New()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/secrets/"+id.String(), func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	_, c := newServer(t, mux)
	if err := c.UpdateSecret(id, "new", "meta", []byte("data")); err != nil {
		t.Fatalf("UpdateSecret: %v", err)
	}
}

func TestUpdateSecretNotFound(t *testing.T) {
	id := uuid.New()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/secrets/"+id.String(), func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	_, c := newServer(t, mux)
	if err := c.UpdateSecret(id, "", "", nil); err == nil {
		t.Fatal("expected error on 404")
	}
}

func TestDeleteSecretSuccess(t *testing.T) {
	id := uuid.New()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/secrets/"+id.String(), func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	_, c := newServer(t, mux)
	if err := c.DeleteSecret(id); err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
}

func TestDeleteSecretNotFound(t *testing.T) {
	id := uuid.New()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/secrets/"+id.String(), func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	_, c := newServer(t, mux)
	if err := c.DeleteSecret(id); err == nil {
		t.Fatal("expected error on 404")
	}
}
