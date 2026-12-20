package wgservice

import (
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/platform/postgres"
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"math"
	"reflect"
	"time"
)

func protocolSelected(p users.Policy) bool {
	return p.WireGuardEnabled || p.OpenVPNEnabled || p.AnyConnectEnabled || p.L2TPEnabled
}

func (s *Service) rejectPolicy(p users.Policy, mutation bool) bool {
	return !protocolSelected(p) || connectionCapRejected(p)
}

func connectionCapRejected(p users.Policy) bool {
	if p.MaxConnections == nil {
		return false
	}
	return *p.MaxConnections < 1
}

func wireguardProfiles(p users.Policy) int {
	if !p.WireGuardEnabled {
		return 0
	}
	return int(users.WireGuardDeviceCount(p))
}

func orderedNodeIDs(ids []string, panel string) []string {
	rest := make([]string, 0, len(ids))
	hasPanel := false
	for _, id := range ids {
		if id == panel {
			hasPanel = true
			continue
		}
		rest = append(rest, id)
	}
	sortStrings(rest)
	if hasPanel {
		return append([]string{panel}, rest...)
	}
	return rest
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

func sameExpiry(a, b users.Policy) bool {
	return a.ExpiryType == b.ExpiryType && reflect.DeepEqual(a.ExpiryDays, b.ExpiryDays) && sameTime(a.ExpiryAt, b.ExpiryAt)
}
func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}
func withoutConnectionCap(p users.Policy) users.Policy {
	p.MaxConnections = nil
	p.ConnectionMode = "unlimited"
	return p
}

func sameEnforcement(a, b users.Policy) bool {

	a.WireGuardEnabled = true
	b.WireGuardEnabled = true
	a.OpenVPNEnabled = false
	b.OpenVPNEnabled = false
	a.AnyConnectEnabled = false
	b.AnyConnectEnabled = false
	a.L2TPEnabled = false
	b.L2TPEnabled = false
	if a.MaxConnections == nil && b.MaxConnections == nil {
		a.ConnectionMode = "unlimited"
		b.ConnectionMode = "unlimited"
	}
	return reflect.DeepEqual(a, b)
}
func managedTemplate(a users.Account, before *users.Account) (wgpolicy.Spec, error) {
	return managedTemplateForChange(a, before, false)
}

func managedTemplateForChange(a users.Account, before *users.Account, resetDuration bool) (wgpolicy.Spec, error) {
	p := a.Policy
	v := wgpolicy.Spec{SpeedKbps: copyPointer(p.SpeedKbps), VolumeBytes: copyPointer(p.VolumeBytes), MaxConnections: copyPointer(p.MaxConnections), ConnectionMode: p.ConnectionMode, ExpiryMode: p.ExpiryType}
	switch p.ExpiryType {
	case "none":
	case "fixed":
		if p.ExpiryAt == nil {
			return v, ErrInvalid
		}
		v.DeadlineUnix = p.ExpiryAt.Round(time.Microsecond).Unix()
	case "duration_days":
		if p.ExpiryDays == nil {
			return v, ErrInvalid
		}
		base := a.CreatedAt
		if before != nil && (resetDuration || !sameExpiry(before.Policy, p)) {
			base = a.UpdatedAt
		}
		if base.IsZero() || *p.ExpiryDays < 1 || *p.ExpiryDays > 3650 || base.Unix() > 253402300799-*p.ExpiryDays*86400 {
			return v, ErrInvalid
		}
		v.DeadlineUnix = base.Unix() + *p.ExpiryDays*86400
	case "first_connection":
		if p.ExpiryDays == nil {
			return v, ErrInvalid
		}
		v.FirstObservedDays = *p.ExpiryDays
	default:
		return v, ErrInvalid
	}
	return v, nil
}

func (s *Service) saveDesiredPolicy(ctx context.Context, tx pgx.Tx, a users.Account, before *users.Account) (wgpolicy.Spec, error) {
	return s.saveDesiredPolicyForChange(ctx, tx, a, before, false)
}

func (s *Service) saveDesiredPolicyForChange(ctx context.Context, tx pgx.Tx, a users.Account, before *users.Account, resetDuration bool) (wgpolicy.Spec, error) {
	if resetDuration && (before == nil || a.Policy.ExpiryType != "duration_days") {
		return wgpolicy.Spec{}, ErrInvalid
	}
	v, e := managedTemplateForChange(a, before, resetDuration)
	if e != nil {
		return v, e
	}
	var mode string
	var days *int64
	var at, anchor *time.Time
	var deadline, rev int64
	e = tx.QueryRow(ctx, `SELECT expiry_mode,expiry_days,expiry_at,duration_anchor,deadline_unix,account_revision FROM wireguard_user_policy_intents WHERE user_id=$1 FOR UPDATE`, a.ResourceID).Scan(&mode, &days, &at, &anchor, &deadline, &rev)
	found := e == nil
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return v, e
	}
	if found {
		if before != nil && rev != before.Revision || before == nil && rev != a.Revision {
			return v, ErrConflict
		}
		if before != nil && !resetDuration && sameExpiry(before.Policy, a.Policy) {
			v.DeadlineUnix = deadline
		} else if a.Policy.ExpiryType == "duration_days" {
			x := a.UpdatedAt
			anchor = &x
		} else {
			anchor = nil
		}
	} else {

		if before != nil && before.Policy.ExpiryType != "none" {
			return v, ErrUnsupportedPolicy
		}
		if a.Policy.ExpiryType == "duration_days" {
			x := a.CreatedAt
			anchor = &x
			if before != nil {
				x = a.UpdatedAt
				anchor = &x
			}
		}
	}
	if a.Policy.ExpiryType != "duration_days" {
		anchor = nil
	}

	if found {
		var changed int64
		result, err := tx.Exec(ctx, `UPDATE wireguard_user_policy_intents SET account_revision=$2,expiry_mode=$3,expiry_days=$4,expiry_at=$5,duration_anchor=$6,deadline_unix=$7,duration_reset_revision=CASE WHEN $9::boolean THEN $2 ELSE duration_reset_revision END WHERE user_id=$1 AND account_revision=$8`, a.ResourceID, a.Revision, a.Policy.ExpiryType, a.Policy.ExpiryDays, a.Policy.ExpiryAt, anchor, v.DeadlineUnix, rev, resetDuration)
		if err != nil {
			return v, err
		}
		changed = result.RowsAffected()
		if changed != 1 {
			return v, ErrConflict
		}
		return v, nil
	}
	_, e = tx.Exec(ctx, `INSERT INTO wireguard_user_policy_intents(user_id,account_revision,expiry_mode,expiry_days,expiry_at,duration_anchor,deadline_unix) VALUES($1,$2,$3,$4,$5,$6,$7)`, a.ResourceID, a.Revision, a.Policy.ExpiryType, a.Policy.ExpiryDays, a.Policy.ExpiryAt, anchor, v.DeadlineUnix)
	return v, e
}
func (s *Service) readDesiredTemplate(ctx context.Context, tx pgx.Tx, a users.Account) (wgpolicy.Spec, error) {
	v, e := managedTemplate(a, nil)
	if e != nil {
		return v, e
	}
	var rev int64
	var mode string
	var days *int64
	var at *time.Time
	var deadline int64
	e = tx.QueryRow(ctx, `SELECT account_revision,expiry_mode,expiry_days,expiry_at,deadline_unix FROM wireguard_user_policy_intents WHERE user_id=$1`, a.ResourceID).Scan(&rev, &mode, &days, &at, &deadline)
	if e != nil {
		return v, e
	}
	var expectedAt *time.Time
	if a.Policy.ExpiryAt != nil {
		v := a.Policy.ExpiryAt.Round(time.Microsecond)
		expectedAt = &v
	}
	if rev != a.Revision || mode != a.Policy.ExpiryType || !reflect.DeepEqual(days, a.Policy.ExpiryDays) || !sameTime(at, expectedAt) {
		return v, ErrStorage
	}
	v.DeadlineUnix = deadline
	if override, err := s.effectiveSpeedOverrideTx(ctx, tx, a.ResourceID); err != nil {
		return v, err
	} else if override != nil {
		v.SpeedKbps = override
	}
	return v, nil
}
func (s *Service) ensureDesiredPolicy(ctx context.Context, tx pgx.Tx, a users.Account) error {
	var exists bool
	if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM wireguard_user_policy_intents WHERE user_id=$1)`, a.ResourceID).Scan(&exists); e != nil {
		return e
	}
	if exists {
		return nil
	}
	if a.Policy.ExpiryType != "none" {
		return ErrUnsupportedPolicy
	}
	_, e := s.saveDesiredPolicy(ctx, tx, a, nil)
	return e
}
func (s *Service) managedSnapshot(ctx context.Context, tx pgx.Tx, a users.Account, v postgres.WGProvision, old *postgres.WGPlacement, epoch string) (wgpolicy.Snapshot, error) {
	template, e := s.readDesiredTemplate(ctx, tx, a)
	if e != nil {
		return wgpolicy.Snapshot{}, e
	}
	b := postgres.WGPolicyBinding{UserID: a.ResourceID, NodeID: v.NodeID, ResourceID: v.ResourceID, Lifetime: v.CommandID, Generation: v.Generation, Revision: 1, MeterEpoch: epoch}

	var storedEpoch string
	e = tx.QueryRow(ctx, `SELECT meter_epoch::text FROM wireguard_user_meters WHERE user_id=$1`, a.ResourceID).Scan(&storedEpoch)
	if e == nil {
		b.MeterEpoch = storedEpoch
	} else if !errors.Is(e, pgx.ErrNoRows) {
		return wgpolicy.Snapshot{}, e
	}
	if old != nil {
		actual, e := s.wg.PolicyBindingTx(ctx, tx, old.NodeID, old.ResourceID)
		if e != nil {
			return wgpolicy.Snapshot{}, e
		}
		if actual.UserID != a.ResourceID || actual.Generation != old.Generation || actual.Revision == math.MaxInt64 {
			return wgpolicy.Snapshot{}, ErrStorage
		}
		b.Revision = actual.Revision + 1
		if actual.MeterEpoch != "" {
			b.MeterEpoch = actual.MeterEpoch
		}
	}
	if b.MeterEpoch == "" {
		return wgpolicy.Snapshot{}, ErrStorage
	}
	return s.wg.BuildPolicyTx(ctx, tx, b, template)
}
