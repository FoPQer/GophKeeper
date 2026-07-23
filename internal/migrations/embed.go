// Package migrations contains embedded SQL migration files for the database.
package migrations

import "embed"

// FS provides access to SQL migration files via embed.
//
//go:embed *.sql
var FS embed.FS
