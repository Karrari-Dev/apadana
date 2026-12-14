package wgservice

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

type BulkTemplate struct {
	ID          int64
	Name        string
	Description *string
	Template    json.RawMessage
	IsDefault   bool
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func (s *Service) ListBulkTemplates(ctx context.Context, hash [32]byte) ([]BulkTemplate, error) {
	if err := s.ready(ctx, hash); err != nil {
		return nil, err
	}
	var owner int64
	if err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		owner = actor.ID
		return nil
	}); err != nil {
		return nil, serviceError(ctx, err)
	}
	rows, err := s.pool.Query(ctx, `SELECT id, name, description, template, is_default, created_at, updated_at FROM user_bulk_templates WHERE owner_id=$1 ORDER BY id`, owner)
	if err != nil {
		return nil, serviceError(ctx, err)
	}
	defer rows.Close()
	out := []BulkTemplate{}
	for rows.Next() {
		var item BulkTemplate
		var raw []byte
		if err = rows.Scan(&item.ID, &item.Name, &item.Description, &raw, &item.IsDefault, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, serviceError(ctx, err)
		}
		if !json.Valid(raw) || len(raw) == 0 || raw[0] != '{' {
			return nil, ErrStorage
		}
		item.Template = json.RawMessage(raw)
		out = append(out, item)
	}
	if err = rows.Err(); err != nil {
		return nil, serviceError(ctx, err)
	}
	return out, nil
}

func (s *Service) SaveBulkTemplate(ctx context.Context, hash [32]byte, name string, description *string, template json.RawMessage, isDefault bool) (BulkTemplate, error) {
	if err := s.ready(ctx, hash); err != nil {
		return BulkTemplate{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 80 || strings.ContainsRune(name, 0) || !utf8.ValidString(name) {
		return BulkTemplate{}, ErrInvalid
	}
	if description != nil {
		text := strings.TrimSpace(*description)
		if text == "" {
			description = nil
		} else if utf8.RuneCountInString(text) > 400 || strings.ContainsRune(text, 0) || !utf8.ValidString(text) {
			return BulkTemplate{}, ErrInvalid
		} else {
			description = &text
		}
	}
	if len(template) == 0 || len(template) > 32768 || !json.Valid(template) || template[0] != '{' {
		return BulkTemplate{}, ErrInvalid
	}
	var saved BulkTemplate
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		var count int
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM user_bulk_templates WHERE owner_id=$1`, actor.ID).Scan(&count); err != nil {
			return err
		}
		if count >= 100 {
			return ErrInvalid
		}
		if isDefault {
			if _, err = tx.Exec(ctx, `UPDATE user_bulk_templates SET is_default=false, updated_at=clock_timestamp() WHERE owner_id=$1 AND is_default`, actor.ID); err != nil {
				return err
			}
		}
		saved.Name = name
		saved.Description = description
		saved.Template = append(json.RawMessage(nil), template...)
		saved.IsDefault = isDefault
		return tx.QueryRow(ctx, `INSERT INTO user_bulk_templates(owner_id,name,description,template,is_default) VALUES($1,$2,$3,$4::jsonb,$5) RETURNING id, created_at, updated_at`, actor.ID, name, description, []byte(template), isDefault).Scan(&saved.ID, &saved.CreatedAt, &saved.UpdatedAt)
	})
	if err != nil {
		return BulkTemplate{}, serviceError(ctx, err)
	}
	return saved, nil
}

func (s *Service) DeleteBulkTemplate(ctx context.Context, hash [32]byte, id int64) error {
	if err := s.ready(ctx, hash); err != nil {
		return err
	}
	if !publicID(id) {
		return ErrInvalid
	}
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM user_bulk_templates WHERE id=$1 AND owner_id=$2`, id, actor.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return nil
	})
	return serviceError(ctx, err)
}
