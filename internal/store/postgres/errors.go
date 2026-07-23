package postgres

import (
	"errors"

	"github.com/FopQer/GophKeeper/internal/domain"
	"github.com/jackc/pgx/v5"
)

// mapNoRows converts pgx.ErrNoRows to domain.ErrNotFound; other errors pass through unchanged.
func mapNoRows(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ErrNotFound
	}
	return err
}
