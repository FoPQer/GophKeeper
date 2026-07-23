package jwt_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	jwtpkg "github.com/FopQer/GophKeeper/pkg/jwt"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

var testSecret = bytes.Repeat([]byte{0xAB}, 32)

func TestIssueAndVerify(t *testing.T) {
	userID := uuid.New()

	token, err := jwtpkg.Issue(testSecret, userID)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if token == "" {
		t.Fatal("expected non-empty token")
	}

	claims, err := jwtpkg.Verify(testSecret, token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.UserID != userID {
		t.Fatalf("userID: got %v, want %v", claims.UserID, userID)
	}
}

func TestVerifyWrongSecret(t *testing.T) {
	token, _ := jwtpkg.Issue(testSecret, uuid.New())
	other := bytes.Repeat([]byte{0x01}, 32)
	if _, err := jwtpkg.Verify(other, token); err == nil {
		t.Fatal("expected error with wrong secret")
	}
}

func TestVerifyTamperedToken(t *testing.T) {
	token, _ := jwtpkg.Issue(testSecret, uuid.New())
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("expected 3-part JWT")
	}
	parts[1] = parts[1] + "tampered"
	if _, err := jwtpkg.Verify(testSecret, strings.Join(parts, ".")); err == nil {
		t.Fatal("expected error on tampered token")
	}
}

func TestVerifyExpiredToken(t *testing.T) {
	claims := jwtpkg.Claims{
		UserID: uuid.New(),
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(-time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now().Add(-2 * time.Hour)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(testSecret)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if _, err = jwtpkg.Verify(testSecret, signed); err == nil {
		t.Fatal("expected error on expired token")
	}
}

func TestVerifyEmptyToken(t *testing.T) {
	if _, err := jwtpkg.Verify(testSecret, ""); err == nil {
		t.Fatal("expected error on empty token")
	}
}

func TestTokenTTL(t *testing.T) {
	userID := uuid.New()
	token, _ := jwtpkg.Issue(testSecret, userID)
	claims, err := jwtpkg.Verify(testSecret, token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	ttl := time.Until(claims.ExpiresAt.Time)
	if ttl < 23*time.Hour || ttl > 25*time.Hour {
		t.Fatalf("expected ~24h TTL, got %v", ttl)
	}
}
