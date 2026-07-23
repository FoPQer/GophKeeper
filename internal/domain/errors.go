package domain

import "errors"

// ErrNotFound is returned when the requested entity does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when an entity with the same key already exists.
var ErrConflict = errors.New("conflict")

// ErrUnauthorized is returned when the provided credentials are invalid.
var ErrUnauthorized = errors.New("unauthorized")
