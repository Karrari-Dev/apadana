package resellersvc

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"apadana.local/apadana/internal/domain/nodeendpoint"
	"apadana.local/apadana/internal/domain/speedtier"
	"apadana.local/apadana/internal/panel/panelsettings"
	"apadana.local/apadana/internal/platform/password"
	"github.com/jackc/pgx/v5"
)

type TieredSpeedPolicy struct {
	Enabled    bool             `json:"enabled"`
	PresetID   *int64           `json:"preset_id"`
	PresetName *string          `json:"preset_name,omitempty"`
	Mode       string           `json:"mode"`
	Window     string           `json:"window"`
	Tiers      []speedtier.Tier `json:"tiers"`
}

type Record struct {
	ID                    int64
	Username              string
	Password              string
	MaxUsers              *int64
	Pool                  *int64
	ClearPool             bool
	Cap                   bool
	Expires               *time.Time
	ClearExpires          bool
	Speed                 *int64
	ClearSpeed            bool
	AllowTieredSpeed      bool
	TieredSpeed           *speedtier.Config
	Protocols             []string
	Nodes                 []int64
	Note                  string
	Active                *bool
	PanelDomain           string
	PanelPath             string
	PanelPort             *int
	ClearPanel            bool
	SubDomain             string
	SubPath               string
	SubPort               *int
	ClearSub              bool
	PanelCert             *string
	SubCert               *string
	TouchMax              bool
	TouchPool             bool
	TouchCap              bool
	TouchExpires          bool
	TouchSpeed            bool
	TouchAllowTieredSpeed bool
	TouchTieredSpeed      bool
	TouchNote             bool
	TouchDomain           bool
	TouchPanel            bool
	TouchSubHost          bool
	TouchSubPath          bool
}

type Item struct {
	ID               int64              `json:"id"`
	AdminID          int64              `json:"admin_id"`
	Username         string             `json:"username"`
	Active           bool               `json:"is_active"`
	MaxUsers         *int64             `json:"max_users"`
	Pool             *int64             `json:"traffic_pool_bytes"`
	Cap              bool               `json:"cap_allocation"`
	Expires          *time.Time         `json:"expires_at"`
	Expired          bool               `json:"expired"`
	Speed            *int64             `json:"speed_limit_kbps"`
	AllowTieredSpeed bool               `json:"allow_tiered_speed"`
	TieredSpeed      *TieredSpeedPolicy `json:"tiered_speed"`
	Protocols        []string           `json:"allowed_protocols"`
	Nodes            []int64            `json:"allowed_node_ids"`
	Note             *string            `json:"note"`
	LastLogin        *time.Time         `json:"last_login_at"`
	Created          time.Time          `json:"created_at"`
	Stats            Stats              `json:"stats"`
	PanelHost        string             `json:"panel_domain"`
	PanelPath        string             `json:"panel_path_prefix"`
	PanelPort        *int               `json:"panel_port"`
	SubHost          string             `json:"sub_domain"`
	SubPath          string             `json:"sub_path_prefix"`
	SubPort          *int               `json:"sub_port"`
	PanelCert        bool               `json:"panel_certificate_set"`
	SubCert          bool               `json:"sub_certificate_set"`
	PanelListening   bool               `json:"panel_listening"`
	PanelLoginURL    string             `json:"panel_login_url"`
}

func assertAllocation(ctx context.Context, tx pgx.Tx, id int64, capOn bool, pool *int64, enabling bool) error {
	if !capOn {
		return nil
	}
	if pool == nil || *pool <= 0 {
		return ErrCapRequires
	}
	var unlimited, allocated int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM user_accounts WHERE owner_id=$1 AND NOT deleted AND ((policy->>'volume_bytes') IS NULL OR (policy->>'volume_bytes') = 'null' OR (policy->>'volume_bytes') !~ '^[0-9]+$' OR (policy->>'volume_bytes')::numeric <= 0)`, id).Scan(&unlimited); err != nil {
		return err
	}
	if enabling && unlimited > 0 {
		return ErrCapUnlimited
	}
	if err := tx.QueryRow(ctx, `SELECT COALESCE(SUM(CASE WHEN (policy->>'volume_bytes') ~ '^[0-9]+$' AND (policy->>'volume_bytes')::numeric > 9223372036854775807 THEN 9223372036854775807 WHEN (policy->>'volume_bytes') ~ '^[0-9]+$' THEN (policy->>'volume_bytes')::bigint ELSE 0 END), 0) FROM user_accounts WHERE owner_id=$1 AND NOT deleted`, id).Scan(&allocated); err != nil {
		return err
	}
	if allocated > *pool {
		return ErrCapPool
	}
	_, err := tx.Exec(ctx, `UPDATE resellers SET allocated_bytes=$2 WHERE id=$1`, id, allocated)
	return err
}

type Stats struct {
	Users     int64 `json:"user_count"`
	Active    int64 `json:"active_user_count"`
	Usage     int64 `json:"usage_bytes"`
	Allocated int64 `json:"allocated_bytes"`
	Exceeded  bool  `json:"pool_exceeded"`
	Unlimited int64 `json:"unlimited_user_count"`
}

func (s *Store) List(ctx context.Context) ([]Item, error) {
	rows, err := s.pool.Query(ctx, itemSQL+` ORDER BY r.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Item{}
	for rows.Next() {
		item, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s.withListen(item))
	}
	return out, rows.Err()
}

func (s *Store) Get(ctx context.Context, id int64) (Item, error) {
	rows, err := s.pool.Query(ctx, itemSQL+` WHERE r.id=$1`, id)
	if err != nil {
		return Item{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err = rows.Err(); err != nil {
			return Item{}, err
		}
		return Item{}, ErrAbsent
	}
	item, err := scanItem(rows)
	if err != nil {
		return Item{}, err
	}
	return s.withListen(item), nil
}

const itemSQL = `SELECT r.id, a.username, a.enabled, r.max_users, r.traffic_pool_bytes, r.cap_allocation, r.expires_at, r.speed_limit_kbps,
 r.allow_tiered_speed, r.tiered_speed_enabled, r.tiered_speed_preset_id, p.name, r.tiered_speed_mode, r.tiered_speed_window, r.tiered_speed_tiers,
 r.allowed_protocols, r.allowed_node_ids, r.note, r.created_at, r.used_bytes, r.allocated_bytes,
 r.panel_domain, r.panel_path, r.panel_port, r.sub_domain, r.sub_path, r.sub_port,
 r.panel_certificate IS NOT NULL, r.sub_certificate IS NOT NULL,
 (SELECT count(*) FROM user_accounts u WHERE u.owner_id=r.id AND NOT u.deleted),
 (SELECT count(*) FROM user_accounts u WHERE u.owner_id=r.id AND NOT u.deleted AND u.active),
 (SELECT count(*) FROM user_accounts u WHERE u.owner_id=r.id AND NOT u.deleted AND ((u.policy->>'volume_bytes') IS NULL OR (u.policy->>'volume_bytes') = 'null' OR (u.policy->>'volume_bytes') !~ '^[0-9]+$' OR (u.policy->>'volume_bytes')::numeric <= 0))
FROM resellers r JOIN identity_admins a ON a.id=r.id LEFT JOIN speed_tier_presets p ON p.id=r.tiered_speed_preset_id`

type scannable interface {
	Scan(dest ...any) error
}

func scanItem(row scannable) (Item, error) {
	var item Item
	var used, allocated int64
	var tierEnabled bool
	var tierPresetID *int64
	var tierPresetName *string
	var tierMode, tierWindow string
	var tierRaw []byte
	err := row.Scan(&item.ID, &item.Username, &item.Active, &item.MaxUsers, &item.Pool, &item.Cap, &item.Expires, &item.Speed,
		&item.AllowTieredSpeed, &tierEnabled, &tierPresetID, &tierPresetName, &tierMode, &tierWindow, &tierRaw,
		&item.Protocols, &item.Nodes, &item.Note, &item.Created, &used, &allocated,
		&item.PanelHost, &item.PanelPath, &item.PanelPort, &item.SubHost, &item.SubPath, &item.SubPort,
		&item.PanelCert, &item.SubCert, &item.Stats.Users, &item.Stats.Active, &item.Stats.Unlimited)
	if err != nil {
		return Item{}, err
	}
	var tiers []speedtier.Tier
	if len(tierRaw) > 0 {
		_ = json.Unmarshal(tierRaw, &tiers)
	}
	if tiers == nil {
		tiers = []speedtier.Tier{}
	}
	if tierMode == "" {
		tierMode = speedtier.ModeGB
	}
	if tierWindow == "" {
		tierWindow = speedtier.Window24h
	}
	item.TieredSpeed = &TieredSpeedPolicy{
		Enabled:    tierEnabled,
		PresetID:   tierPresetID,
		PresetName: tierPresetName,
		Mode:       tierMode,
		Window:     tierWindow,
		Tiers:      tiers,
	}
	item.AdminID = item.ID
	if item.Protocols == nil {
		item.Protocols = []string{}
	}
	if item.Nodes == nil {
		item.Nodes = []int64{}
	}
	item.Stats.Usage = used
	item.Stats.Allocated = allocated
	item.Expired = item.Expires != nil && !item.Expires.After(time.Now())
	item.Stats.Exceeded = item.Pool != nil && used >= *item.Pool
	return item, nil
}

func resolveTieredSpeedTx(ctx context.Context, tx pgx.Tx, input *speedtier.Config, speedCapKbps *int64, enforceSpeedCap bool) (speedtier.Config, string, error) {
	cfg := speedtier.Config{
		Enabled: false,
		Mode:    speedtier.ModeGB,
		Window:  speedtier.Window24h,
		Tiers:   []speedtier.Tier{},
	}
	if input != nil {
		cfg.Enabled = input.Enabled
		if input.PresetID != nil {
			if *input.PresetID < 1 {
				return cfg, "[]", ErrInvalid
			}
			var pMode, pWindow string
			var pTiersRaw []byte
			err := tx.QueryRow(ctx, `SELECT mode, reset_window, tiers_json FROM speed_tier_presets WHERE id=$1`, *input.PresetID).Scan(&pMode, &pWindow, &pTiersRaw)
			if errors.Is(err, pgx.ErrNoRows) {
				return cfg, "[]", ErrInvalid
			}
			if err != nil {
				return cfg, "[]", err
			}
			var pTiers []speedtier.Tier
			if err = json.Unmarshal(pTiersRaw, &pTiers); err != nil {
				return cfg, "[]", ErrInvalid
			}
			pid := *input.PresetID
			cfg.PresetID = &pid
			cfg.Mode = pMode
			cfg.Window = pWindow
			cfg.Tiers = pTiers
		} else {
			cfg.PresetID = nil
			cfg.Mode = speedtier.NormalizeMode(input.Mode)
			cfg.Window = speedtier.NormalizeWindow(input.Window)
			cfg.Tiers = append([]speedtier.Tier(nil), input.Tiers...)
		}
		if cfg.Mode == "" {
			cfg.Mode = speedtier.ModeGB
		}
		if cfg.Window == "" {
			cfg.Window = speedtier.Window24h
		}
		dummyLimit := 100 * speedtier.BytesPerGB
		if err := speedtier.Validate(cfg, &dummyLimit); err != nil {
			return cfg, "[]", ErrInvalid
		}
		if cfg.Enabled && enforceSpeedCap && speedCapKbps != nil && *speedCapKbps > 0 {
			for _, t := range cfg.Tiers {
				if int64(t.SpeedMbps)*speedtier.KbpsPerMbps > *speedCapKbps {
					return cfg, "[]", ErrInvalid
				}
			}
		}
	}
	if cfg.Tiers == nil {
		cfg.Tiers = []speedtier.Tier{}
	}
	raw, err := json.Marshal(cfg.Tiers)
	if err != nil {
		return cfg, "[]", ErrInvalid
	}
	return cfg, string(raw), nil
}

func (s *Store) Create(ctx context.Context, hash string, rec Record) (Item, error) {
	if !validName(rec.Username) || !validSecret(rec.Password) {
		return Item{}, ErrInvalid
	}
	rec, err := normalize(rec, s.originPort, true)
	if err != nil {
		return Item{}, err
	}
	if rec.Cap && (rec.Pool == nil || *rec.Pool <= 0) {
		return Item{}, ErrCapRequires
	}
	var id int64
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockResellerPorts(ctx, tx); err != nil {
			return err
		}
		var userName bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_accounts WHERE username=$1)`, rec.Username).Scan(&userName); err != nil {
			return err
		}
		if userName {
			return ErrExists
		}
		tierCfg, tierJSON, err := resolveTieredSpeedTx(ctx, tx, rec.TieredSpeed, rec.Speed, true)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO identity_admins(username,password_hash,role,security_epoch,enabled,mfa_enabled) VALUES($1,$2,'reseller',1,true,false) RETURNING id`, rec.Username, hash).Scan(&id); err != nil {
			return err
		}
		if err := sameHost(ctx, tx, id, rec.PanelDomain, *rec.PanelPort); err != nil {
			return err
		}
		if rec.PanelPort != nil && rec.SubPort != nil {
			if err := portsFree(ctx, tx, id, *rec.PanelPort, *rec.SubPort); err != nil {
				return err
			}
			if err := s.checkPorts(Item{}, *rec.PanelPort, *rec.SubPort); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO resellers(id,max_users,traffic_pool_bytes,cap_allocation,expires_at,speed_limit_kbps,allow_tiered_speed,tiered_speed_enabled,tiered_speed_preset_id,tiered_speed_mode,tiered_speed_window,tiered_speed_tiers,allowed_protocols,allowed_node_ids,note,panel_domain,panel_path,panel_port,sub_domain,sub_path,sub_port,panel_certificate,sub_certificate)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)`, id, rec.MaxUsers, rec.Pool, rec.Cap, rec.Expires, rec.Speed, rec.AllowTieredSpeed, tierCfg.Enabled, tierCfg.PresetID, tierCfg.Mode, tierCfg.Window, tierJSON, rec.Protocols, rec.Nodes, emptyNote(rec.Note), rec.PanelDomain, rec.PanelPath, rec.PanelPort, rec.SubDomain, rec.SubPath, rec.SubPort, rec.PanelCert, rec.SubCert)
		return err
	})
	if conflict(err) || errors.Is(err, ErrExists) {
		return Item{}, ErrExists
	}
	if err != nil {
		return Item{}, err
	}
	_ = s.Refresh(ctx)
	return s.Get(ctx, id)
}

func (s *Store) Update(ctx context.Context, id int64, hash string, rec Record) (Item, error) {
	if rec.ClearPanel || rec.ClearSub {
		return Item{}, ErrInvalid
	}
	current, err := s.Get(ctx, id)
	if err != nil {
		return Item{}, err
	}
	if rec.PanelPort == nil && !rec.ClearPanel {
		rec.PanelPort = current.PanelPort
	}
	if rec.SubPort == nil && !rec.ClearSub {
		rec.SubPort = current.SubPort
	}
	if rec.Protocols == nil {
		rec.Protocols = current.Protocols
	}
	if rec.Nodes == nil {
		rec.Nodes = current.Nodes
	}
	if !rec.TouchMax {
		rec.MaxUsers = current.MaxUsers
	}
	if !rec.TouchPool && !rec.ClearPool {
		rec.Pool = current.Pool
	}
	if !rec.TouchCap {
		rec.Cap = current.Cap
	}
	if !rec.TouchExpires && !rec.ClearExpires {
		rec.Expires = current.Expires
	}
	if !rec.TouchSpeed && !rec.ClearSpeed {
		rec.Speed = current.Speed
	}
	if !rec.TouchAllowTieredSpeed {
		rec.AllowTieredSpeed = current.AllowTieredSpeed
	}
	if !rec.TouchTieredSpeed && current.TieredSpeed != nil {
		rec.TieredSpeed = &speedtier.Config{
			Enabled:  current.TieredSpeed.Enabled,
			PresetID: current.TieredSpeed.PresetID,
			Mode:     current.TieredSpeed.Mode,
			Window:   current.TieredSpeed.Window,
			Tiers:    current.TieredSpeed.Tiers,
		}
	}
	if !rec.TouchNote && current.Note != nil {
		rec.Note = *current.Note
	}
	if !rec.TouchDomain {
		rec.PanelDomain = current.PanelHost
	}
	if !rec.TouchPanel {
		rec.PanelPath = current.PanelPath
	}
	if !rec.TouchSubHost {
		rec.SubDomain = current.SubHost
	}
	if !rec.TouchSubPath {
		rec.SubPath = current.SubPath
	}
	if rec.ClearPool {
		rec.Pool = nil
	}
	if rec.ClearPool && !rec.TouchCap {
		rec.Cap = false
	}
	rec, err = normalize(rec, s.originPort, false)
	if err != nil {
		return Item{}, err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockResellerPorts(ctx, tx); err != nil {
			return err
		}
		if rec.TouchMax && rec.MaxUsers != nil {
			var locked int64
			if err := tx.QueryRow(ctx, `SELECT id FROM resellers WHERE id=$1 FOR UPDATE`, id).Scan(&locked); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrAbsent
				}
				return err
			}
			var count int64
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM user_accounts WHERE owner_id=$1 AND NOT deleted`, id).Scan(&count); err != nil {
				return err
			}
			if *rec.MaxUsers < count {
				return ErrInvalid
			}
		}
		if rec.ClearExpires {
			rec.Expires = nil
		}
		if rec.ClearSpeed {
			rec.Speed = nil
		}
		if rec.ClearPanel {
			rec.PanelPort = nil
		}
		if rec.ClearSub {
			rec.SubPort = nil
		}
		tierCfg, tierJSON, err := resolveTieredSpeedTx(ctx, tx, rec.TieredSpeed, rec.Speed, rec.TouchTieredSpeed)
		if err != nil {
			return err
		}
		if err := sameHost(ctx, tx, id, rec.PanelDomain, *rec.PanelPort); err != nil {
			return err
		}
		if rec.PanelPort != nil && rec.SubPort != nil {
			if err := portsFree(ctx, tx, id, *rec.PanelPort, *rec.SubPort); err != nil {
				return err
			}
			if err := s.checkPorts(current, *rec.PanelPort, *rec.SubPort); err != nil {
				return err
			}
		}
		if rec.Expires == nil || rec.Expires.After(time.Now()) {
			if _, err := tx.Exec(ctx, `UPDATE resellers SET expiry_alerted=false WHERE id=$1`, id); err != nil {
				return err
			}
		}
		if err := assertAllocation(ctx, tx, id, rec.Cap, rec.Pool, !current.Cap && rec.Cap); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE resellers SET max_users=$2, traffic_pool_bytes=$3, cap_allocation=$4, expires_at=$5, speed_limit_kbps=$6, allow_tiered_speed=$7, tiered_speed_enabled=$8, tiered_speed_preset_id=$9, tiered_speed_mode=$10, tiered_speed_window=$11, tiered_speed_tiers=$12::jsonb, allowed_protocols=$13, allowed_node_ids=$14, note=$15, panel_domain=$16, panel_path=$17, panel_port=$18, sub_domain=$19, sub_path=$20, sub_port=$21, panel_certificate=COALESCE($22, panel_certificate), sub_certificate=COALESCE($23, sub_certificate) WHERE id=$1`, id, rec.MaxUsers, rec.Pool, rec.Cap, rec.Expires, rec.Speed, rec.AllowTieredSpeed, tierCfg.Enabled, tierCfg.PresetID, tierCfg.Mode, tierCfg.Window, tierJSON, rec.Protocols, rec.Nodes, emptyNote(rec.Note), rec.PanelDomain, rec.PanelPath, rec.PanelPort, rec.SubDomain, rec.SubPath, rec.SubPort, rec.PanelCert, rec.SubCert)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrAbsent
		}
		if hash != "" {
			if _, err = tx.Exec(ctx, `UPDATE identity_admins SET password_hash=$2, security_epoch=security_epoch+1 WHERE id=$1 AND role='reseller'`, id, hash); err != nil {
				return err
			}
		}
		if rec.Active != nil {
			if _, err = tx.Exec(ctx, `UPDATE identity_admins SET enabled=$2 WHERE id=$1 AND role='reseller'`, id, *rec.Active); err != nil {
				return err
			}
		}
		if rec.Active != nil && !*rec.Active {
			return s.closeOver(ctx, tx, &id)
		}
		var expired bool
		if err = tx.QueryRow(ctx, `SELECT expires_at IS NOT NULL AND expires_at<=clock_timestamp() FROM resellers WHERE id=$1`, id).Scan(&expired); err != nil {
			return err
		}
		if expired {
			return s.closeOver(ctx, tx, &id)
		}
		return s.releaseHold(ctx, tx, id)
	})
	if err != nil {
		return Item{}, err
	}
	_ = s.Refresh(ctx)
	return s.Get(ctx, id)
}

func (s *Store) Reset(ctx context.Context, id int64) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE resellers SET used_bytes=0 WHERE id=$1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrAbsent
		}
		return s.releaseHold(ctx, tx, id)
	})
	return err
}

func emptyNote(value string) *string {
	value = stringsTrim(value)
	if value == "" {
		return nil
	}
	return &value
}

func stringsTrim(value string) string {
	for len(value) > 0 && (value[0] == ' ' || value[0] == '\n' || value[0] == '\t') {
		value = value[1:]
	}
	for len(value) > 0 && (value[len(value)-1] == ' ' || value[len(value)-1] == '\n' || value[len(value)-1] == '\t') {
		value = value[:len(value)-1]
	}
	return value
}

func normalize(rec Record, origin int, creating bool) (Record, error) {
	var err error
	if rec.PanelPath, err = cleanPath(rec.PanelPath); err != nil {
		return rec, err
	}
	if rec.SubPath, err = cleanPath(rec.SubPath); err != nil {
		return rec, err
	}
	if rec.PanelDomain, err = cleanDomain(rec.PanelDomain); err != nil {
		return rec, err
	}
	if rec.SubDomain, err = cleanDomain(rec.SubDomain); err != nil {
		return rec, err
	}
	if rec.Protocols == nil {
		rec.Protocols = []string{}
	}
	if rec.Nodes == nil {
		rec.Nodes = []int64{}
	}
	seen := map[string]bool{}
	for _, name := range rec.Protocols {
		if seen[name] || (name != "openvpn" && name != "wireguard" && name != "anyconnect" && name != "l2tp") {
			return rec, ErrInvalid
		}
		seen[name] = true
	}
	if len(seen) == 0 {
		return rec, ErrInvalid
	}
	ids := map[int64]bool{}
	for _, id := range rec.Nodes {
		if id < 1 || ids[id] {
			return rec, ErrInvalid
		}
		ids[id] = true
	}
	if rec.MaxUsers != nil && (*rec.MaxUsers < 0 || *rec.MaxUsers > 1000000) {
		return rec, ErrInvalid
	}
	if rec.Pool != nil && *rec.Pool < 0 {
		return rec, ErrInvalid
	}
	if rec.Speed != nil && *rec.Speed < 0 {
		return rec, ErrInvalid
	}
	if rec.Cap && (rec.Pool == nil || *rec.Pool <= 0) {
		return rec, ErrCapRequires
	}
	if len(rec.Note) > 500 {
		return rec, ErrInvalid
	}
	if rec.PanelPort == nil || rec.SubPort == nil {
		return rec, ErrInvalid
	}
	if *rec.PanelPort == *rec.SubPort {
		return rec, PortError{Port: *rec.PanelPort, Reason: "must not be shared by the reseller panel and subscription"}
	}
	for _, port := range []int{*rec.PanelPort, *rec.SubPort} {
		switch {
		case port == nodeendpoint.Port:
			return rec, PortError{Port: port, Reason: "is reserved for the node API"}
		case port == origin:
			return rec, PortError{Port: port, Reason: "is already assigned to the main panel"}
		case !panelsettings.ValidDedicatedSubscriptionPort(port, 0, 0):
			return rec, PortError{Port: port, Reason: "is not available for a browser service"}
		}
	}
	return rec, nil
}

func HashPassword(ctx context.Context, secret string) (string, error) {
	if !validSecret(secret) {
		return "", ErrInvalid
	}
	return password.Hash(ctx, []byte(secret))
}

func IsAbsent(err error) bool { return errors.Is(err, ErrAbsent) }
