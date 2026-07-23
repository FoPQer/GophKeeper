// Package domain contains the core business entities of the system.
package domain

import (
	"time"

	"github.com/google/uuid"
)

// User represents a registered system user.
type User struct {
	// ID is the unique user identifier.
	ID uuid.UUID
	// Login is the unique user login.
	Login string
	// PasswordHash is the bcrypt-hashed password.
	PasswordHash string
	// CreatedAt is the time the user registered.
	CreatedAt time.Time
}
