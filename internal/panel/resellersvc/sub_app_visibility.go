package resellersvc

import (
	"context"
	"encoding/json"
)

func decodeSubAppVisibility(raw []byte) (map[string]map[string]bool, error) {
	var payload map[string]map[string]*bool
	if json.Unmarshal(raw, &payload) != nil || payload == nil {
		return nil, ErrInvalid
	}
	visibility := make(map[string]map[string]bool)
	for protocol, entries := range payload {
		switch protocol {
		case "openvpn", "wireguard", "anyconnect", "l2tp":
		default:
			return nil, ErrInvalid
		}
		if entries == nil {
			return nil, ErrInvalid
		}
		hidden := make(map[string]bool)
		for platform, value := range entries {
			switch platform {
			case "ios", "android", "windows", "macos", "linux":
			default:
				return nil, ErrInvalid
			}
			if value == nil {
				return nil, ErrInvalid
			}
			if *value {
				hidden[platform] = true
			}
		}
		if len(hidden) > 0 {
			visibility[protocol] = hidden
		}
	}
	return visibility, nil
}

func (s *Store) SaveSubAppVisibility(ctx context.Context, id int64, raw []byte) (map[string]any, error) {
	visibility, err := decodeSubAppVisibility(raw)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(visibility)
	if err != nil {
		return nil, err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE resellers SET sub_app_visibility=$2 WHERE id=$1`, id, string(encoded))
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrAbsent
	}
	return s.SubAppearance(ctx, id)
}
