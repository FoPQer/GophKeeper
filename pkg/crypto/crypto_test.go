package crypto_test

import (
	"bytes"
	"testing"

	"github.com/FopQer/GophKeeper/pkg/crypto"
)

func key32() []byte {
	return bytes.Repeat([]byte{0x01}, 32)
}

func TestEncryptDecryptRoundtrip(t *testing.T) {
	key := key32()
	plain := []byte("secret payload 42")

	ct, err := crypto.Encrypt(key, plain)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(ct, plain) {
		t.Fatal("ciphertext must differ from plaintext")
	}

	got, err := crypto.Decrypt(key, ct)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("got %q, want %q", got, plain)
	}
}

func TestEncryptNonceIsRandom(t *testing.T) {
	key := key32()
	plain := []byte("same data")

	ct1, _ := crypto.Encrypt(key, plain)
	ct2, _ := crypto.Encrypt(key, plain)

	if bytes.Equal(ct1, ct2) {
		t.Fatal("two encryptions of the same plaintext must produce different ciphertexts")
	}
}

func TestDecryptWrongKey(t *testing.T) {
	key := key32()
	ct, _ := crypto.Encrypt(key, []byte("data"))

	wrongKey := bytes.Repeat([]byte{0xFF}, 32)
	if _, err := crypto.Decrypt(wrongKey, ct); err == nil {
		t.Fatal("expected error with wrong key")
	}
}

func TestDecryptTooShort(t *testing.T) {
	if _, err := crypto.Decrypt(key32(), []byte("short")); err == nil {
		t.Fatal("expected error on too-short ciphertext")
	}
}

func TestDecryptTamperedCiphertext(t *testing.T) {
	key := key32()
	ct, _ := crypto.Encrypt(key, []byte("hello"))
	ct[len(ct)-1] ^= 0xFF
	if _, err := crypto.Decrypt(key, ct); err == nil {
		t.Fatal("expected authentication error on tampered ciphertext")
	}
}

func TestDeriveKeyDeterministic(t *testing.T) {
	master := key32()
	salt := []byte("user-uuid-bytes")

	k1 := crypto.DeriveKey(master, salt)
	k2 := crypto.DeriveKey(master, salt)
	if !bytes.Equal(k1, k2) {
		t.Fatal("DeriveKey must be deterministic")
	}
}

func TestDeriveKeyDifferentSalts(t *testing.T) {
	master := key32()
	k1 := crypto.DeriveKey(master, []byte("salt1"))
	k2 := crypto.DeriveKey(master, []byte("salt2"))
	if bytes.Equal(k1, k2) {
		t.Fatal("different salts must produce different keys")
	}
}

func TestDeriveKeyLength(t *testing.T) {
	k := crypto.DeriveKey(key32(), []byte("salt"))
	if len(k) != 32 {
		t.Fatalf("expected 32-byte key, got %d", len(k))
	}
}
