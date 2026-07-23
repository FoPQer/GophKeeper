package domain

import (
	"time"

	"github.com/google/uuid"
)

// SecretType defines the kind of stored secret.
type SecretType string

const (
	// SecretTypeLoginPassword is a login/password pair.
	SecretTypeLoginPassword SecretType = "login_password"
	// SecretTypeText is arbitrary text.
	SecretTypeText SecretType = "text"
	// SecretTypeBinary is arbitrary binary data.
	SecretTypeBinary SecretType = "binary"
	// SecretTypeCard is bank card data.
	SecretTypeCard SecretType = "card"
)

// Secret represents a unit of private data owned by a user.
// The Data field is stored encrypted (AES-256-GCM) on the server side.
type Secret struct {
	// ID is the unique secret identifier.
	ID uuid.UUID
	// UserID is the identifier of the secret owner.
	UserID uuid.UUID
	// Type is the kind of stored data.
	Type SecretType
	// Name is a human-readable secret name.
	Name string
	// Metadata is arbitrary text metadata (URL, bank name, tags, etc.).
	Metadata string
	// Data holds the encrypted secret contents; kept in plaintext in memory.
	Data []byte
	// Version is a monotonically increasing update counter used for synchronisation.
	Version int
	// UpdatedAt is the time of the last modification.
	UpdatedAt time.Time
	// CreatedAt is the time the secret was created.
	CreatedAt time.Time
}
