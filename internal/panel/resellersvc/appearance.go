package resellersvc

import (
	"context"
	"strconv"
	"unicode/utf8"

	"apadana.local/apadana/internal/panel/panelsettings"
	"github.com/jackc/pgx/v5"
)

func (s *Store) PanelTheme(ctx context.Context, id int64) (map[string]any, error) {
	var raw string
	err := s.pool.QueryRow(ctx, `SELECT panel_theme_json FROM resellers WHERE id=$1`, id).Scan(&raw)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, ErrAbsent
		}
		return nil, err
	}
	return panelsettings.ThemeDocument(raw), nil
}

func (s *Store) SavePanelTheme(ctx context.Context, id int64, body []byte) (map[string]any, error) {
	encoded, view, err := panelsettings.EncodeTheme(body)
	if err != nil {
		return nil, ErrInvalid
	}
	tag, err := s.pool.Exec(ctx, `UPDATE resellers SET panel_theme_json=$2 WHERE id=$1`, id, encoded)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrAbsent
	}
	return view, nil
}

func (s *Store) ResetPanelTheme(ctx context.Context, id int64) (map[string]any, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE resellers SET panel_theme_json='' WHERE id=$1`, id)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrAbsent
	}
	return panelsettings.ThemeDocument(""), nil
}

func (s *Store) SubAppearance(ctx context.Context, id int64) (map[string]any, error) {
	var inherit bool
	var theme, name, welcome, support, channel, appVisibility string
	var rev int64
	var logo []byte
	err := s.pool.QueryRow(ctx, `SELECT sub_inherit, sub_theme_json, sub_name, sub_welcome, sub_support, sub_channel, sub_logo, sub_logo_rev, sub_app_visibility FROM resellers WHERE id=$1`, id).Scan(&inherit, &theme, &name, &welcome, &support, &channel, &logo, &rev, &appVisibility)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, ErrAbsent
		}
		return nil, err
	}
	visibility, err := decodeSubAppVisibility([]byte(appVisibility))
	if err != nil {
		return nil, err
	}
	shown := theme
	if inherit {
		shown = ""
	}
	return map[string]any{
		"inherit": inherit,
		"theme":   panelsettings.ThemeDocument(shown),
		"brand": map[string]any{
			"name": name, "welcome_text": welcome, "support_contact": support, "channel_url": channel,
			"has_logo": len(logo) > 0, "logo_rev": strconv.FormatInt(rev, 10),
		},
		"app_visibility": visibility,
	}, nil
}

func (s *Store) SetSubInherit(ctx context.Context, id int64, inherit bool) (map[string]any, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE resellers SET sub_inherit=$2 WHERE id=$1`, id, inherit)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrAbsent
	}
	return s.SubAppearance(ctx, id)
}

func (s *Store) SaveSubTheme(ctx context.Context, id int64, body []byte) (map[string]any, error) {
	encoded, _, err := panelsettings.EncodeTheme(body)
	if err != nil {
		return nil, ErrInvalid
	}
	tag, err := s.pool.Exec(ctx, `UPDATE resellers SET sub_theme_json=$2, sub_inherit=false WHERE id=$1`, id, encoded)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrAbsent
	}
	return s.SubAppearance(ctx, id)
}

func (s *Store) ResetSubTheme(ctx context.Context, id int64) (map[string]any, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE resellers SET sub_theme_json='' WHERE id=$1`, id)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrAbsent
	}
	return s.SubAppearance(ctx, id)
}

func (s *Store) SaveSubBrand(ctx context.Context, id int64, name, welcome, support, channel string) (map[string]any, error) {
	if utf8.RuneCountInString(name) > 64 || utf8.RuneCountInString(welcome) > 280 || utf8.RuneCountInString(support) > 120 || utf8.RuneCountInString(channel) > 200 {
		return nil, ErrInvalid
	}
	tag, err := s.pool.Exec(ctx, `UPDATE resellers SET sub_name=$2, sub_welcome=$3, sub_support=$4, sub_channel=$5 WHERE id=$1`, id, name, welcome, support, channel)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrAbsent
	}
	return s.SubAppearance(ctx, id)
}

func (s *Store) SaveSubLogo(ctx context.Context, id int64, logo []byte) (map[string]any, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE resellers SET sub_logo=$2, sub_logo_rev=sub_logo_rev+1 WHERE id=$1`, id, logo)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrAbsent
	}
	return s.SubAppearance(ctx, id)
}

func (s *Store) SubLogo(ctx context.Context, id int64) ([]byte, error) {
	var logo []byte
	err := s.pool.QueryRow(ctx, `SELECT sub_logo FROM resellers WHERE id=$1`, id).Scan(&logo)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, ErrAbsent
		}
		return nil, err
	}
	if len(logo) == 0 {
		return nil, ErrAbsent
	}
	return logo, nil
}
