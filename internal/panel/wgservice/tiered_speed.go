package wgservice

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/speedtier"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type SpeedTierPreset struct {
	ID               int64            `json:"id"`
	Name             string           `json:"name"`
	Mode             string           `json:"mode"`
	Window           string           `json:"window"`
	Tiers            []speedtier.Tier `json:"tiers"`
	LinkedUsersCount int64            `json:"linked_users_count"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

type SpeedTierPresetInput struct {
	Name   string           `json:"name"`
	Mode   string           `json:"mode"`
	Window string           `json:"window"`
	Tiers  []speedtier.Tier `json:"tiers"`
}

type TieredSpeedInput struct {
	Enabled  bool             `json:"enabled"`
	PresetID *int64           `json:"preset_id"`
	Mode     string           `json:"mode"`
	Window   string           `json:"window"`
	Tiers    []speedtier.Tier `json:"tiers"`
}

type TieredSpeedState struct {
	Enabled            bool             `json:"enabled"`
	PresetID           *int64           `json:"preset_id"`
	PresetName         *string          `json:"preset_name,omitempty"`
	Mode               string           `json:"mode"`
	Window             string           `json:"window"`
	Tiers              []speedtier.Tier `json:"tiers"`
	ActiveTierIndex    int              `json:"active_tier_index"`
	EffectiveSpeedKbps *int64           `json:"effective_speed_kbps"`
	WindowUsedBytes    int64            `json:"window_used_bytes"`
	EnforcedByReseller bool             `json:"enforced_by_reseller,omitempty"`
}

type resellerTierPolicy struct {
	exists           bool
	allowTieredSpeed bool
	speedCapKbps     *int64
	cfg              speedtier.Config
}

func sameInt64Ptr(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func sameTimePtr(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.UTC().Equal(b.UTC())
}

func loadResellerTierPolicyTx(ctx context.Context, tx pgx.Tx, ownerID int64) (resellerTierPolicy, error) {
	if ownerID < 1 {
		return resellerTierPolicy{}, nil
	}
	var (
		allow    bool
		speedCap *int64
		enabled  bool
		presetID *int64
		mode     string
		window   string
		tiersRaw []byte
	)
	err := tx.QueryRow(ctx, `
SELECT allow_tiered_speed, speed_limit_kbps, tiered_speed_enabled, tiered_speed_preset_id,
       tiered_speed_mode, tiered_speed_window, tiered_speed_tiers
FROM resellers WHERE id=$1`, ownerID).Scan(&allow, &speedCap, &enabled, &presetID, &mode, &window, &tiersRaw)
	if errors.Is(err, pgx.ErrNoRows) {
		return resellerTierPolicy{}, nil
	}
	if err != nil {
		return resellerTierPolicy{}, err
	}
	var tiers []speedtier.Tier
	if len(tiersRaw) > 0 {
		_ = json.Unmarshal(tiersRaw, &tiers)
	}
	return resellerTierPolicy{
		exists:           true,
		allowTieredSpeed: allow,
		speedCapKbps:     speedCap,
		cfg: speedtier.Config{
			Enabled:  enabled,
			PresetID: presetID,
			Mode:     mode,
			Window:   window,
			Tiers:    nonNilTiers(tiers),
		},
	}, nil
}

func (s *Service) effectiveSpeedOverrideTx(ctx context.Context, tx pgx.Tx, resourceID string) (*int64, error) {
	var applied *int64
	err := tx.QueryRow(ctx, `SELECT tiered_speed_applied_kbps FROM user_accounts WHERE resource_id=$1`, resourceID).Scan(&applied)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if applied != nil && *applied > 0 {
		return copyPointer(applied), nil
	}
	return nil, nil
}

func (s *Service) pushLocalWireGuardSpeedTx(ctx context.Context, tx pgx.Tx, a users.Account) error {
	if !a.Active || a.Deleted || !a.Policy.WireGuardEnabled {
		return nil
	}
	rows, err := tx.Query(ctx, `
SELECT b.node_id::text, b.peer_resource_id::text, p.generation, p.revision, p.state
FROM user_wireguard_bindings b
JOIN user_locations l ON l.node_id=b.node_id AND l.is_main
JOIN wireguard_placements p ON p.node_id=b.node_id AND p.resource_id=b.peer_resource_id
WHERE b.user_resource_id=$1 AND b.is_current AND p.state IN ('active', 'pending')
ORDER BY b.peer_resource_id`, a.ResourceID)
	if err != nil {
		return err
	}
	type peerRow struct {
		nodeID, peerID, state string
		generation, revision  int64
	}
	var peers []peerRow
	for rows.Next() {
		var p peerRow
		if err = rows.Scan(&p.nodeID, &p.peerID, &p.generation, &p.revision, &p.state); err != nil {
			rows.Close()
			return err
		}
		peers = append(peers, p)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, peer := range peers {
		actual, err := s.wg.PolicyBindingTx(ctx, tx, peer.nodeID, peer.peerID)
		if errors.Is(err, postgres.ErrWGNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		cmdID, err := randomUUID()
		if err != nil {
			return err
		}
		v := postgres.WGProvision{
			NodeID:     peer.nodeID,
			ResourceID: peer.peerID,
			Generation: actual.Generation,
			CommandID:  actual.Lifetime,
		}
		before := &postgres.WGPlacement{
			NodeID:     peer.nodeID,
			ResourceID: peer.peerID,
			Generation: peer.generation,
			Revision:   peer.revision,
			State:      peer.state,
		}
		snap, err := s.managedSnapshot(ctx, tx, a, v, before, actual.MeterEpoch)
		if err != nil {
			return err
		}
		if _, err = s.wg.UpdatePolicyTx(ctx, tx, cmdID, peer.generation, peer.revision, actual.Revision, snap); err != nil {
			if errors.Is(err, postgres.ErrWGConflict) || errors.Is(err, postgres.ErrWGNotFound) {
				continue
			}
			return err
		}
	}
	return nil
}

func (s *Service) pushRemoteSpeedTx(ctx context.Context, tx pgx.Tx, userID int64, resourceID string) error {
	rows, err := tx.Query(ctx, `SELECT node_id FROM remote_assignments WHERE user_id=$1 ORDER BY node_id`, userID)
	if err != nil {
		return err
	}
	nodes := map[int64]struct{}{}
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		nodes[id] = struct{}{}
	}
	err = rows.Err()
	rows.Close()
	if err != nil || len(nodes) == 0 {
		return err
	}
	revisions := make(map[int64]int64, len(nodes))
	for _, id := range orderedAssignmentNodeIDs(nodes) {
		var rev int64
		err = tx.QueryRow(ctx, `UPDATE remote_nodes SET desired_revision=desired_revision+1, sync_error=NULL, updated_at=clock_timestamp() WHERE id=$1 RETURNING desired_revision`, id).Scan(&rev)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE remote_assignments SET revision=$2 WHERE node_id=$1 AND user_id=$3`, id, rev, userID); err != nil {
			return err
		}
		revisions[id] = rev
	}
	return s.queueAssignmentCommands(ctx, tx, resourceID, nil, nodes, nil, revisions)
}

func (s *Service) applyUserTieredSpeedTx(ctx context.Context, tx pgx.Tx, actorRole string, a users.Account, input *TieredSpeedInput, isCreate bool) (bool, error) {
	var (
		curEnabled     bool
		curPresetID    *int64
		curMode        string
		curWindow      string
		curTiersRaw    []byte
		curStart       *time.Time
		curBaseline    int64
		curResStart    *time.Time
		curResBaseline int64
		curApplied     *int64
	)
	if err := tx.QueryRow(ctx, `
SELECT tiered_speed_enabled, speed_tier_preset_id, tiered_speed_mode, tiered_speed_window,
       tiered_speed_tiers, tiered_speed_window_start, tiered_speed_window_baseline_bytes,
       reseller_tiered_window_start, reseller_tiered_window_baseline_bytes, tiered_speed_applied_kbps
FROM user_accounts WHERE id=$1 FOR UPDATE`, a.ID).Scan(
		&curEnabled, &curPresetID, &curMode, &curWindow, &curTiersRaw, &curStart, &curBaseline,
		&curResStart, &curResBaseline, &curApplied,
	); err != nil {
		return false, err
	}

	resPolicy, err := loadResellerTierPolicyTx(ctx, tx, a.OwnerID)
	if err != nil {
		return false, err
	}

	if actorRole == "reseller" && input != nil {
		if !resPolicy.allowTieredSpeed {
			if input.Enabled || input.PresetID != nil || len(input.Tiers) > 0 {
				return false, ErrForbidden
			}
		} else if input.PresetID != nil {
			return false, ErrForbidden
		}
	}

	if input == nil && !curEnabled && !resPolicy.cfg.Enabled && curApplied == nil && curResStart == nil && curResBaseline == 0 {
		return false, nil
	}

	var curTiers []speedtier.Tier
	if len(curTiersRaw) > 0 {
		_ = json.Unmarshal(curTiersRaw, &curTiers)
	}

	cfg := speedtier.Config{
		Enabled:  curEnabled,
		PresetID: copyPointer(curPresetID),
		Mode:     curMode,
		Window:   curWindow,
		Tiers:    curTiers,
	}
	windowStart := curStart
	baseline := curBaseline

	var currentUsed int64
	if !isCreate {
		view, err := s.accessResult(ctx, tx, a.ResourceID, a.Policy)
		if err != nil {
			return false, err
		}
		currentUsed = view.Used
	}
	now := time.Now().UTC()

	if input != nil {
		cfg.Enabled = input.Enabled
		if input.PresetID != nil {
			if *input.PresetID < 1 {
				return false, ErrInvalid
			}
			var pMode, pWindow string
			var pTiersRaw []byte
			err := tx.QueryRow(ctx, `SELECT mode, reset_window, tiers_json FROM speed_tier_presets WHERE id=$1`, *input.PresetID).Scan(&pMode, &pWindow, &pTiersRaw)
			if errors.Is(err, pgx.ErrNoRows) {
				return false, ErrNotFound
			}
			if err != nil {
				return false, err
			}
			var pTiers []speedtier.Tier
			if err = json.Unmarshal(pTiersRaw, &pTiers); err != nil {
				return false, ErrStorage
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
		if err := speedtier.Validate(cfg, a.Policy.VolumeBytes); err != nil {
			return false, ErrInvalid
		}
		if actorRole == "reseller" && cfg.Enabled {
			if resPolicy.speedCapKbps != nil && *resPolicy.speedCapKbps > 0 {
				for _, tier := range cfg.Tiers {
					if int64(tier.SpeedMbps)*speedtier.KbpsPerMbps > *resPolicy.speedCapKbps {
						return false, ErrResellerLimit
					}
				}
			}
			if a.Policy.SpeedKbps != nil && *a.Policy.SpeedKbps > 0 {
				for _, tier := range cfg.Tiers {
					if int64(tier.SpeedMbps)*speedtier.KbpsPerMbps > *a.Policy.SpeedKbps {
						return false, ErrInvalid
					}
				}
			}
		}
		if cfg.Enabled {
			if !curEnabled || curWindow != cfg.Window {
				if _, hasWindow := speedtier.WindowDuration(cfg.Window); hasWindow {
					t := now
					windowStart = &t
					baseline = currentUsed
				} else {
					windowStart = nil
					baseline = 0
				}
			}
		} else {
			windowStart = nil
			baseline = 0
		}
	} else {
		if cfg.Enabled {
			if err := speedtier.Validate(cfg, a.Policy.VolumeBytes); err != nil {
				return false, ErrInvalid
			}
		}
	}

	userEv := speedtier.Evaluate(a.Policy.SpeedKbps, cfg, currentUsed, baseline, a.Policy.VolumeBytes, windowStart, now)
	if !cfg.Enabled {
		userEv.AppliedOverrideKbps = nil
		userEv.NextWindowStart = nil
		userEv.NextBaselineBytes = 0
	}

	resEv := speedtier.Evaluation{ActiveTierIndex: -1}
	if resPolicy.cfg.Enabled {
		resEv = speedtier.Evaluate(a.Policy.SpeedKbps, resPolicy.cfg, currentUsed, curResBaseline, a.Policy.VolumeBytes, curResStart, now)
	} else {
		resEv.AppliedOverrideKbps = nil
		resEv.NextWindowStart = nil
		resEv.NextBaselineBytes = 0
	}

	_, applied := speedtier.CombineEvaluations(a.Policy.SpeedKbps, resPolicy.speedCapKbps, userEv, resEv)

	tiersJSON, err := json.Marshal(nonNilTiers(cfg.Tiers))
	if err != nil {
		return false, ErrStorage
	}
	if _, err = tx.Exec(ctx, `
UPDATE user_accounts
SET tiered_speed_enabled=$2,
    speed_tier_preset_id=$3,
    tiered_speed_mode=$4,
    tiered_speed_window=$5,
    tiered_speed_tiers=$6::jsonb,
    tiered_speed_window_start=$7,
    tiered_speed_window_baseline_bytes=$8,
    reseller_tiered_window_start=$9,
    reseller_tiered_window_baseline_bytes=$10,
    tiered_speed_applied_kbps=$11
WHERE id=$1`,
		a.ID, cfg.Enabled, cfg.PresetID, cfg.Mode, cfg.Window, string(tiersJSON),
		userEv.NextWindowStart, userEv.NextBaselineBytes,
		resEv.NextWindowStart, resEv.NextBaselineBytes, applied,
	); err != nil {
		return false, err
	}
	return !sameInt64Ptr(curApplied, applied), nil
}

func (s *Service) resetUserTieredSpeedTx(ctx context.Context, tx pgx.Tx, a users.Account) error {
	var enabled bool
	var window string
	var applied *int64
	err := tx.QueryRow(ctx, `SELECT tiered_speed_enabled, tiered_speed_window, tiered_speed_applied_kbps FROM user_accounts WHERE id=$1 FOR UPDATE`, a.ID).Scan(&enabled, &window, &applied)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	resPolicy, err := loadResellerTierPolicyTx(ctx, tx, a.OwnerID)
	if err != nil {
		return err
	}
	if !enabled && !resPolicy.cfg.Enabled && applied == nil {
		return nil
	}
	var nextStart *time.Time
	if enabled {
		if _, hasWindow := speedtier.WindowDuration(window); hasWindow {
			t := time.Now().UTC()
			nextStart = &t
		}
	}
	var nextResStart *time.Time
	if resPolicy.cfg.Enabled {
		if _, hasWindow := speedtier.WindowDuration(resPolicy.cfg.Window); hasWindow {
			t := time.Now().UTC()
			nextResStart = &t
		}
	}
	if _, err = tx.Exec(ctx, `
UPDATE user_accounts
SET tiered_speed_window_start=$2,
    tiered_speed_window_baseline_bytes=0,
    reseller_tiered_window_start=$3,
    reseller_tiered_window_baseline_bytes=0,
    tiered_speed_applied_kbps=NULL
WHERE id=$1`, a.ID, nextStart, nextResStart); err != nil {
		return err
	}
	if applied != nil {
		if err = s.pushLocalWireGuardSpeedTx(ctx, tx, a); err != nil {
			return err
		}
		if err = s.pushRemoteSpeedTx(ctx, tx, a.ID, a.ResourceID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) UpdateUserTieredSpeed(ctx context.Context, hash [32]byte, id int64, input TieredSpeedInput) (users.Account, error) {
	if err := s.ready(ctx, hash); err != nil {
		return users.Account{}, err
	}
	if !publicID(id) {
		return users.Account{}, ErrInvalid
	}
	var updated users.Account
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, hash)
		if err != nil {
			return err
		}
		current, err := s.users.GetTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if current.Deleted {
			return ErrNotFound
		}
		if err = s.ownAccount(actor, current.OwnerID); err != nil {
			return err
		}
		changed, err := s.applyUserTieredSpeedTx(ctx, tx, actor.Role, current, &input, false)
		if err != nil {
			return err
		}
		if changed && current.Active {
			if err = s.pushLocalWireGuardSpeedTx(ctx, tx, current); err != nil {
				return err
			}
			if err = s.pushRemoteSpeedTx(ctx, tx, current.ID, current.ResourceID); err != nil {
				return err
			}
		}
		updated = current
		return nil
	})
	if err != nil {
		return users.Account{}, serviceError(ctx, err)
	}
	return updated, nil
}

func (s *Service) ReconcileResellerUsersTieredSpeed(ctx context.Context, resellerID int64) error {
	if s == nil || s.pool == nil || ctx == nil || resellerID < 1 {
		return nil
	}
	rows, err := s.pool.Query(ctx, `SELECT id FROM user_accounts WHERE owner_id=$1 AND NOT deleted ORDER BY id`, resellerID)
	if err != nil {
		return err
	}
	var userIDs []int64
	for rows.Next() {
		var uid int64
		if err = rows.Scan(&uid); err != nil {
			rows.Close()
			return err
		}
		userIDs = append(userIDs, uid)
	}
	err = rows.Err()
	rows.Close()
	if err != nil || len(userIDs) == 0 {
		return err
	}
	for _, uid := range userIDs {
		if err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
			account, err := s.users.GetTx(ctx, tx, uid)
			if err != nil || account.Deleted {
				return nil
			}
			changed, err := s.applyUserTieredSpeedTx(ctx, tx, "admin", account, nil, false)
			if err != nil {
				return err
			}
			if changed && account.Active {
				if err = s.pushLocalWireGuardSpeedTx(ctx, tx, account); err != nil {
					return err
				}
				if err = s.pushRemoteSpeedTx(ctx, tx, account.ID, account.ResourceID); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) ReconcileTieredSpeed(ctx context.Context) error {
	if s == nil || s.pool == nil || ctx == nil {
		return nil
	}
	type candidate struct {
		id              int64
		resourceID      string
		username        string
		active          bool
		policyRaw       []byte
		userEnabled     bool
		mode            string
		window          string
		tiersRaw        []byte
		start           *time.Time
		baseline        int64
		resStart        *time.Time
		resBaseline     int64
		applied         *int64
		resSpeedCap     *int64
		resEnabled      bool
		resMode         string
		resWindow       string
		resTiersRaw     []byte
	}
	rows, err := s.pool.Query(ctx, `
SELECT u.id, u.resource_id::text, u.username, u.active, u.policy,
       u.tiered_speed_enabled, u.tiered_speed_mode, u.tiered_speed_window, u.tiered_speed_tiers,
       u.tiered_speed_window_start, u.tiered_speed_window_baseline_bytes,
       u.reseller_tiered_window_start, u.reseller_tiered_window_baseline_bytes, u.tiered_speed_applied_kbps,
       r.speed_limit_kbps, COALESCE(r.tiered_speed_enabled, false),
       COALESCE(r.tiered_speed_mode, 'gb'), COALESCE(r.tiered_speed_window, '24h'), COALESCE(r.tiered_speed_tiers, '[]'::jsonb)
FROM user_accounts u
LEFT JOIN resellers r ON r.id=u.owner_id
WHERE NOT u.deleted AND (u.tiered_speed_enabled OR COALESCE(r.tiered_speed_enabled, false) OR u.tiered_speed_applied_kbps IS NOT NULL)`)
	if err != nil {
		return err
	}
	var list []candidate
	for rows.Next() {
		var c candidate
		if err = rows.Scan(
			&c.id, &c.resourceID, &c.username, &c.active, &c.policyRaw,
			&c.userEnabled, &c.mode, &c.window, &c.tiersRaw, &c.start, &c.baseline,
			&c.resStart, &c.resBaseline, &c.applied,
			&c.resSpeedCap, &c.resEnabled, &c.resMode, &c.resWindow, &c.resTiersRaw,
		); err != nil {
			rows.Close()
			return err
		}
		c.policyRaw = append([]byte(nil), c.policyRaw...)
		c.tiersRaw = append([]byte(nil), c.tiersRaw...)
		c.resTiersRaw = append([]byte(nil), c.resTiersRaw...)
		list = append(list, c)
	}
	err = rows.Err()
	rows.Close()
	if err != nil || len(list) == 0 {
		return err
	}
	resources := make([]string, len(list))
	for i, c := range list {
		resources[i] = c.resourceID
	}
	usageRows, err := accessRows(ctx, s.pool, resources)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, c := range list {
		var policy users.Policy
		if err := json.Unmarshal(c.policyRaw, &policy); err != nil {
			continue
		}
		var tiers []speedtier.Tier
		if len(c.tiersRaw) > 0 {
			if err := json.Unmarshal(c.tiersRaw, &tiers); err != nil {
				continue
			}
		}
		var resTiers []speedtier.Tier
		if len(c.resTiersRaw) > 0 {
			if err := json.Unmarshal(c.resTiersRaw, &resTiers); err != nil {
				continue
			}
		}
		view, err := s.accessFrom(c.resourceID, policy, usageRows[c.resourceID])
		if err != nil {
			continue
		}
		userCfg := speedtier.Config{
			Enabled: c.userEnabled,
			Mode:    c.mode,
			Window:  c.window,
			Tiers:   tiers,
		}
		userEv := speedtier.Evaluate(policy.SpeedKbps, userCfg, view.Used, c.baseline, policy.VolumeBytes, c.start, now)
		if !c.userEnabled {
			userEv.AppliedOverrideKbps = nil
			userEv.NextWindowStart = nil
			userEv.NextBaselineBytes = 0
		}
		resEv := speedtier.Evaluation{ActiveTierIndex: -1}
		if c.resEnabled {
			resCfg := speedtier.Config{
				Enabled: true,
				Mode:    c.resMode,
				Window:  c.resWindow,
				Tiers:   resTiers,
			}
			resEv = speedtier.Evaluate(policy.SpeedKbps, resCfg, view.Used, c.resBaseline, policy.VolumeBytes, c.resStart, now)
		}
		_, applied := speedtier.CombineEvaluations(policy.SpeedKbps, c.resSpeedCap, userEv, resEv)
		speedChanged := !sameInt64Ptr(c.applied, applied)
		windowChanged := !sameTimePtr(c.start, userEv.NextWindowStart) || c.baseline != userEv.NextBaselineBytes ||
			!sameTimePtr(c.resStart, resEv.NextWindowStart) || c.resBaseline != resEv.NextBaselineBytes
		if !speedChanged && !windowChanged {
			continue
		}
		_ = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
			account, err := s.users.GetTx(ctx, tx, c.id)
			if err != nil || account.Deleted {
				return nil
			}
			var curApplied *int64
			if err = tx.QueryRow(ctx, `SELECT tiered_speed_applied_kbps FROM user_accounts WHERE id=$1 FOR UPDATE`, c.id).Scan(&curApplied); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `
UPDATE user_accounts
SET tiered_speed_window_start=$2,
    tiered_speed_window_baseline_bytes=$3,
    reseller_tiered_window_start=$4,
    reseller_tiered_window_baseline_bytes=$5,
    tiered_speed_applied_kbps=$6
WHERE id=$1`, c.id, userEv.NextWindowStart, userEv.NextBaselineBytes, resEv.NextWindowStart, resEv.NextBaselineBytes, applied); err != nil {
				return err
			}
			if !sameInt64Ptr(curApplied, applied) && account.Active {
				if err = s.pushLocalWireGuardSpeedTx(ctx, tx, account); err != nil {
					return err
				}
				if err = s.pushRemoteSpeedTx(ctx, tx, account.ID, account.ResourceID); err != nil {
					return err
				}
			}
			return nil
		})
	}
	return nil
}

func (s *Service) TieredSpeedStates(ctx context.Context, hash [32]byte, accounts []users.Account) (map[int64]*TieredSpeedState, error) {
	if err := s.ready(ctx, hash); err != nil {
		return nil, err
	}
	out := make(map[int64]*TieredSpeedState, len(accounts))
	if len(accounts) == 0 {
		return out, nil
	}
	ids := make([]int64, len(accounts))
	resources := make([]string, len(accounts))
	byID := make(map[int64]users.Account, len(accounts))
	for i, a := range accounts {
		ids[i] = a.ID
		resources[i] = a.ResourceID
		byID[a.ID] = a
	}
	usageRows, err := accessRows(ctx, s.pool, resources)
	if err != nil {
		return nil, serviceError(ctx, err)
	}
	rows, err := s.pool.Query(ctx, `
SELECT u.id, u.tiered_speed_enabled, u.speed_tier_preset_id, p.name,
       u.tiered_speed_mode, u.tiered_speed_window, u.tiered_speed_tiers,
       u.tiered_speed_window_start, u.tiered_speed_window_baseline_bytes,
       u.reseller_tiered_window_start, u.reseller_tiered_window_baseline_bytes,
       r.speed_limit_kbps, COALESCE(r.tiered_speed_enabled, false),
       COALESCE(r.tiered_speed_mode, 'gb'), COALESCE(r.tiered_speed_window, '24h'), COALESCE(r.tiered_speed_tiers, '[]'::jsonb)
FROM user_accounts u
LEFT JOIN speed_tier_presets p ON p.id=u.speed_tier_preset_id
LEFT JOIN resellers r ON r.id=u.owner_id
WHERE u.id = ANY($1::bigint[])`, ids)
	if err != nil {
		return nil, serviceError(ctx, err)
	}
	defer rows.Close()
	now := time.Now().UTC()
	for rows.Next() {
		var (
			id          int64
			enabled     bool
			presetID    *int64
			presetName  *string
			mode        string
			window      string
			tiersRaw    []byte
			start       *time.Time
			baseline    int64
			resStart    *time.Time
			resBaseline int64
			resSpeedCap *int64
			resEnabled  bool
			resMode     string
			resWindow   string
			resTiersRaw []byte
		)
		if err = rows.Scan(
			&id, &enabled, &presetID, &presetName, &mode, &window, &tiersRaw, &start, &baseline,
			&resStart, &resBaseline, &resSpeedCap, &resEnabled, &resMode, &resWindow, &resTiersRaw,
		); err != nil {
			return nil, serviceError(ctx, err)
		}
		var tiers []speedtier.Tier
		if len(tiersRaw) > 0 {
			_ = json.Unmarshal(tiersRaw, &tiers)
		}
		var resTiers []speedtier.Tier
		if len(resTiersRaw) > 0 {
			_ = json.Unmarshal(resTiersRaw, &resTiers)
		}
		account := byID[id]
		view, _ := s.accessFrom(account.ResourceID, account.Policy, usageRows[account.ResourceID])
		cfg := speedtier.Config{
			Enabled:  enabled,
			PresetID: presetID,
			Mode:     mode,
			Window:   window,
			Tiers:    nonNilTiers(tiers),
		}
		userEv := speedtier.Evaluate(account.Policy.SpeedKbps, cfg, view.Used, baseline, account.Policy.VolumeBytes, start, now)
		if !enabled {
			userEv.AppliedOverrideKbps = nil
		}
		resEv := speedtier.Evaluation{ActiveTierIndex: -1}
		if resEnabled {
			resCfg := speedtier.Config{
				Enabled: true,
				Mode:    resMode,
				Window:  resWindow,
				Tiers:   nonNilTiers(resTiers),
			}
			resEv = speedtier.Evaluate(account.Policy.SpeedKbps, resCfg, view.Used, resBaseline, account.Policy.VolumeBytes, resStart, now)
		}
		effective, _ := speedtier.CombineEvaluations(account.Policy.SpeedKbps, resSpeedCap, userEv, resEv)
		out[id] = &TieredSpeedState{
			Enabled:            enabled,
			PresetID:           presetID,
			PresetName:         presetName,
			Mode:               mode,
			Window:             window,
			Tiers:              nonNilTiers(tiers),
			ActiveTierIndex:    userEv.ActiveTierIndex,
			EffectiveSpeedKbps: effective,
			WindowUsedBytes:    userEv.WindowUsedBytes,
			EnforcedByReseller: resEnabled,
		}
	}
	if err = rows.Err(); err != nil {
		return nil, serviceError(ctx, err)
	}
	return out, nil
}

func (s *Service) ListSpeedTierPresets(ctx context.Context, hash [32]byte) ([]SpeedTierPreset, error) {
	if err := s.ready(ctx, hash); err != nil {
		return nil, err
	}
	actor, err := s.actor(ctx, hash)
	if err != nil {
		return nil, err
	}
	if actor.Role != "admin" {
		return nil, ErrForbidden
	}
	rows, err := s.pool.Query(ctx, `
SELECT p.id, p.name, p.mode, p.reset_window, p.tiers_json, p.created_at, p.updated_at,
       COUNT(u.id) FILTER (WHERE u.id IS NOT NULL AND NOT u.deleted AND u.tiered_speed_enabled) AS linked
FROM speed_tier_presets p
LEFT JOIN user_accounts u ON u.speed_tier_preset_id=p.id
GROUP BY p.id
ORDER BY p.id ASC`)
	if err != nil {
		return nil, serviceError(ctx, err)
	}
	defer rows.Close()
	out := []SpeedTierPreset{}
	for rows.Next() {
		var item SpeedTierPreset
		var raw []byte
		if err = rows.Scan(&item.ID, &item.Name, &item.Mode, &item.Window, &raw, &item.CreatedAt, &item.UpdatedAt, &item.LinkedUsersCount); err != nil {
			return nil, serviceError(ctx, err)
		}
		if err = json.Unmarshal(raw, &item.Tiers); err != nil {
			return nil, ErrStorage
		}
		item.Tiers = nonNilTiers(item.Tiers)
		out = append(out, item)
	}
	if err = rows.Err(); err != nil {
		return nil, serviceError(ctx, err)
	}
	return out, nil
}

func (s *Service) CreateSpeedTierPreset(ctx context.Context, hash [32]byte, input SpeedTierPresetInput) (SpeedTierPreset, error) {
	if err := s.ready(ctx, hash); err != nil {
		return SpeedTierPreset{}, err
	}
	actor, err := s.actor(ctx, hash)
	if err != nil {
		return SpeedTierPreset{}, err
	}
	if actor.Role != "admin" {
		return SpeedTierPreset{}, ErrForbidden
	}
	name := strings.TrimSpace(input.Name)
	mode := speedtier.NormalizeMode(input.Mode)
	window := speedtier.NormalizeWindow(input.Window)
	if err = speedtier.ValidatePreset(name, mode, window, input.Tiers); err != nil {
		return SpeedTierPreset{}, ErrInvalid
	}
	raw, err := json.Marshal(nonNilTiers(input.Tiers))
	if err != nil {
		return SpeedTierPreset{}, ErrStorage
	}
	var out SpeedTierPreset
	err = s.pool.QueryRow(ctx, `
INSERT INTO speed_tier_presets(name, mode, reset_window, tiers_json)
VALUES($1, $2, $3, $4::jsonb)
RETURNING id, name, mode, reset_window, created_at, updated_at`,
		name, mode, window, string(raw),
	).Scan(&out.ID, &out.Name, &out.Mode, &out.Window, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return SpeedTierPreset{}, ErrConflict
		}
		return SpeedTierPreset{}, serviceError(ctx, err)
	}
	out.Tiers = nonNilTiers(input.Tiers)
	return out, nil
}

func (s *Service) UpdateSpeedTierPreset(ctx context.Context, hash [32]byte, id int64, input SpeedTierPresetInput) (SpeedTierPreset, error) {
	if err := s.ready(ctx, hash); err != nil {
		return SpeedTierPreset{}, err
	}
	if !publicID(id) {
		return SpeedTierPreset{}, ErrInvalid
	}
	actor, err := s.actor(ctx, hash)
	if err != nil {
		return SpeedTierPreset{}, err
	}
	if actor.Role != "admin" {
		return SpeedTierPreset{}, ErrForbidden
	}
	name := strings.TrimSpace(input.Name)
	mode := speedtier.NormalizeMode(input.Mode)
	window := speedtier.NormalizeWindow(input.Window)
	if err = speedtier.ValidatePreset(name, mode, window, input.Tiers); err != nil {
		return SpeedTierPreset{}, ErrInvalid
	}
	raw, err := json.Marshal(nonNilTiers(input.Tiers))
	if err != nil {
		return SpeedTierPreset{}, ErrStorage
	}
	var out SpeedTierPreset
	var linkedResellerIDs []int64
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var oldWindow string
		err := tx.QueryRow(ctx, `SELECT reset_window FROM speed_tier_presets WHERE id=$1 FOR UPDATE`, id).Scan(&oldWindow)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if mode == speedtier.ModePercent {
			var unlimitedCount int64
			if err = tx.QueryRow(ctx, `
SELECT COUNT(*) FROM user_accounts
WHERE speed_tier_preset_id=$1 AND NOT deleted AND tiered_speed_enabled
  AND (policy->>'volume_bytes' IS NULL OR policy->>'volume_bytes' = '' OR (policy->>'volume_bytes')::bigint <= 0)`, id).Scan(&unlimitedCount); err != nil {
				return err
			}
			if unlimitedCount > 0 {
				return ErrInvalid
			}
		}
		err = tx.QueryRow(ctx, `
UPDATE speed_tier_presets
SET name=$2, mode=$3, reset_window=$4, tiers_json=$5::jsonb, updated_at=clock_timestamp()
WHERE id=$1
RETURNING id, name, mode, reset_window, created_at, updated_at`,
			id, name, mode, window, string(raw),
		).Scan(&out.ID, &out.Name, &out.Mode, &out.Window, &out.CreatedAt, &out.UpdatedAt)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrConflict
			}
			return err
		}
		out.Tiers = nonNilTiers(input.Tiers)

		resRows, err := tx.Query(ctx, `
UPDATE resellers
SET tiered_speed_mode=$2, tiered_speed_window=$3, tiered_speed_tiers=$4::jsonb
WHERE tiered_speed_preset_id=$1
RETURNING id`, id, mode, window, string(raw))
		if err != nil {
			return err
		}
		for resRows.Next() {
			var rid int64
			if err = resRows.Scan(&rid); err != nil {
				resRows.Close()
				return err
			}
			linkedResellerIDs = append(linkedResellerIDs, rid)
		}
		err = resRows.Err()
		resRows.Close()
		if err != nil {
			return err
		}

		rows, err := tx.Query(ctx, `SELECT id FROM user_accounts WHERE speed_tier_preset_id=$1 AND NOT deleted ORDER BY id FOR UPDATE`, id)
		if err != nil {
			return err
		}
		var userIDs []int64
		for rows.Next() {
			var uid int64
			if err = rows.Scan(&uid); err != nil {
				rows.Close()
				return err
			}
			userIDs = append(userIDs, uid)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, uid := range userIDs {
			account, err := s.users.GetTx(ctx, tx, uid)
			if err != nil || account.Deleted {
				continue
			}
			pid := id
			in := TieredSpeedInput{
				Enabled:  true,
				PresetID: &pid,
				Mode:     mode,
				Window:   window,
				Tiers:    out.Tiers,
			}
			changed, err := s.applyUserTieredSpeedTx(ctx, tx, "admin", account, &in, false)
			if err != nil {
				return err
			}
			out.LinkedUsersCount++
			if changed && account.Active {
				if err = s.pushLocalWireGuardSpeedTx(ctx, tx, account); err != nil {
					return err
				}
				if err = s.pushRemoteSpeedTx(ctx, tx, account.ID, account.ResourceID); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return SpeedTierPreset{}, serviceError(ctx, err)
	}
	for _, rid := range linkedResellerIDs {
		_ = s.ReconcileResellerUsersTieredSpeed(ctx, rid)
	}
	return out, nil
}

func (s *Service) DeleteSpeedTierPreset(ctx context.Context, hash [32]byte, id int64) error {
	if err := s.ready(ctx, hash); err != nil {
		return err
	}
	if !publicID(id) {
		return ErrInvalid
	}
	actor, err := s.actor(ctx, hash)
	if err != nil {
		return err
	}
	if actor.Role != "admin" {
		return ErrForbidden
	}
	err = s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE user_accounts SET speed_tier_preset_id=NULL WHERE speed_tier_preset_id=$1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE resellers SET tiered_speed_preset_id=NULL WHERE tiered_speed_preset_id=$1`, id); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM speed_tier_presets WHERE id=$1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	if err != nil {
		return serviceError(ctx, err)
	}
	return nil
}

func nonNilTiers(tiers []speedtier.Tier) []speedtier.Tier {
	if tiers == nil {
		return []speedtier.Tier{}
	}
	out := make([]speedtier.Tier, len(tiers))
	copy(out, tiers)
	return out
}

func hasUserFields(in ChangeInput) bool {
	return in.Username.Present ||
		in.Note.Present ||
		in.Tags.Present ||
		in.Active.Present ||
		in.NodeIDs.Present ||
		in.Policy.VolumeBytes.Present ||
		in.Policy.SpeedKbps.Present ||
		in.Policy.MaxConnections.Present ||
		in.Policy.ConnectionMode.Present ||
		in.Policy.OpenVPNEnabled.Present ||
		in.Policy.WireGuardEnabled.Present ||
		in.Policy.AnyConnectEnabled.Present ||
		in.Policy.L2TPEnabled.Present ||
		in.Policy.ExpiryType.Present ||
		in.Policy.ExpiryDays.Present ||
		in.Policy.ExpiryAt.Present ||
		len(in.OpenVPNPassword) > 0 ||
		len(in.AnyConnectPassword) > 0 ||
		len(in.L2TPPassword) > 0
}
