package ovpnaccess

import (
	"context"
	"errors"
	"strconv"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/protocols/openvpn"
	"github.com/jackc/pgx/v5"
)

const accountLimit = 64
const maxUnix int64 = 253402300799

type Account struct {
	Name            string
	Enabled, Active bool
	Deleted         bool
	Speed           *int64
	Limit           openvpn.Limit
}

type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

var errNoService = errors.New("openvpn service is not running")
var errAccounts = errors.New("openvpn account query failed")

const accountSQL = `
SELECT u.resource_id::text,
       CASE WHEN (u.policy->>'volume_bytes') ~ '^[0-9]{1,18}$' THEN u.policy->>'volume_bytes' ELSE '' END,
       CASE WHEN u.tiered_speed_applied_kbps IS NOT NULL AND u.tiered_speed_applied_kbps > 0 THEN u.tiered_speed_applied_kbps::text WHEN (u.policy->>'speed_kbps') ~ '^[0-9]{1,9}$' THEN u.policy->>'speed_kbps' ELSE '' END,
       COALESCE(u.policy->>'expiry_type', ''),
       CASE WHEN (u.policy->>'expiry_days') ~ '^[0-9]{1,4}$' THEN u.policy->>'expiry_days' ELSE '' END,
       COALESCE(u.policy->>'expiry_at', ''),
       u.created_at,
       ` + users.AccountDeadlineSQL + `,
       EXTRACT(EPOCH FROM clock_timestamp())::bigint,
       COALESCE(bp.cutoff_upload_bytes::text, ''),
       COALESCE(bp.cutoff_download_bytes::text, ''),
       COALESCE(bp.late_upload_bytes::text, ''),
       COALESCE(bp.late_download_bytes::text, ''),
       COALESCE(ut.upload_bytes,0) - COALESCE(ot.upload_bytes,0) + COALESCE(remote.up,0),
       COALESCE(ut.download_bytes,0) - COALESCE(ot.download_bytes,0) + COALESCE(remote.down,0),
       u.id
FROM (SELECT * FROM user_accounts WHERE NOT deleted AND active AND policy->>'openvpn_enabled' = 'true' AND id > $1 ORDER BY id LIMIT 64) u
LEFT JOIN accounting_user_totals ut ON ut.user_id = u.resource_id
LEFT JOIN accounting_protocol_totals ot ON ot.user_id = u.resource_id AND ot.protocol = 'openvpn'
LEFT JOIN accounting_billing_periods bp ON bp.user_id = u.resource_id AND bp.closed_at IS NULL
LEFT JOIN LATERAL (
 SELECT COALESCE(SUM(GREATEST(0, r.upload_bytes - COALESCE(b.upload_bytes,0))),0) AS up,
        COALESCE(SUM(GREATEST(0, r.download_bytes - COALESCE(b.download_bytes,0))),0) AS down
 FROM (SELECT node_id, upload_bytes, download_bytes FROM remote_usage WHERE owner_id=u.resource_id
       UNION ALL
       SELECT node_id, upload_bytes, download_bytes FROM remote_usage WHERE owner_id IS NULL AND username=u.username) r
 LEFT JOIN remote_usage_baselines b ON b.user_id=u.resource_id AND b.node_id=r.node_id
) remote ON true
WHERE NOT u.deleted AND u.active AND u.policy->>'openvpn_enabled' = 'true' AND u.id > $1
ORDER BY u.id
LIMIT 64`

func EnforceStored(ctx context.Context, q Querier, session openvpn.Limiter) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if q == nil {
		return errAccounts
	}
	accounts, err := loadAccounts(ctx, q)
	if err != nil {
		return err
	}
	return Enforce(ctx, session, accounts)
}

func EnforceRemote(ctx context.Context, q Querier, remote func(context.Context, []Account) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if q == nil || remote == nil {
		return errAccounts
	}
	accounts, err := loadAccounts(ctx, q)
	if err != nil {
		return err
	}
	if err = attachConnectionCaps(ctx, q, accounts); err != nil {
		return err
	}
	return remote(ctx, accounts)
}

func attachConnectionCaps(ctx context.Context, q Querier, accounts []Account) error {
	if len(accounts) == 0 {
		return nil
	}
	names := make([]string, len(accounts))
	for i := range accounts {
		names[i] = accounts[i].Name
	}
	rows, err := q.Query(ctx, `SELECT resource_id::text, CASE WHEN COALESCE(policy->>'connection_mode','strict') = 'strict' AND (policy->>'max_connections') ~ '^[1-9][0-9]*$' THEN (policy->>'max_connections')::bigint END FROM user_accounts WHERE NOT deleted AND active AND resource_id::text = ANY($1::text[])`, names)
	if err != nil {
		return errAccounts
	}
	defer rows.Close()
	caps := map[string]int64{}
	for rows.Next() {
		var name string
		var cap *int64
		if err = rows.Scan(&name, &cap); err != nil {
			return errAccounts
		}
		if cap != nil && command.ValidID(name) {
			caps[name] = *cap
		}
	}
	if err = rows.Err(); err != nil {
		return errAccounts
	}
	for i := range accounts {
		if n, ok := caps[accounts[i].Name]; ok {
			value := n
			accounts[i].Limit.Connections = &value
		}
	}
	return nil
}

func Enforce(ctx context.Context, session openvpn.Limiter, accounts []Account) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var first error
	for _, account := range accounts {
		if err := ctx.Err(); err != nil {
			return err
		}
		if account.Deleted || !account.Active || !account.Enabled || !command.ValidID(account.Name) {
			continue
		}
		if session == nil {
			if first == nil {
				first = errNoService
			}
			continue
		}
		if _, _, err := session.EnforceLimit(account.Name, account.Limit); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func loadAccounts(ctx context.Context, q Querier) ([]Account, error) {
	var out []Account
	var cursor int64
	for {
		rows, err := q.Query(ctx, accountSQL, cursor)
		if err != nil {
			return nil, errAccounts
		}
		page := 0
		for rows.Next() {
			var resource, volume, speed, expiryType, expiryDays, expiryAt, cutUp, cutDown, lateUp, lateDown string
			var created time.Time
			var deadline, now, otherUp, otherDown, id int64
			if err = rows.Scan(&resource, &volume, &speed, &expiryType, &expiryDays, &expiryAt, &created, &deadline, &now, &cutUp, &cutDown, &lateUp, &lateDown, &otherUp, &otherDown, &id); err != nil {
				rows.Close()
				return nil, errAccounts
			}
			account, err := parseAccount(resource, volume, speed, expiryType, expiryDays, expiryAt, created, now, cutUp, cutDown, lateUp, lateDown, otherUp, otherDown)
			if err != nil {
				rows.Close()
				return nil, err
			}
			account.Limit.Deadline = users.EnforcementDeadline(expiryType, deadline, account.Limit.Deadline)
			out = append(out, account)
			cursor = id
			page++
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, errAccounts
		}
		if page < accountLimit {
			return out, nil
		}
	}
}

func parseAccount(resource, volume, speed, expiryType, expiryDays, expiryAt string, created time.Time, now int64, cutUp, cutDown, lateUp, lateDown string, otherUp, otherDown int64) (Account, error) {
	if !command.ValidID(resource) {
		return Account{}, openvpn.ErrInvalid
	}
	vol, err := optionalCounter(volume)
	if err != nil {
		return Account{}, err
	}
	days, err := optionalCounter(expiryDays)
	if err != nil {
		return Account{}, err
	}
	at, err := optionalTime(expiryAt)
	if err != nil {
		return Account{}, err
	}
	limit, err := limitFor(vol, expiryType, at, days, created, now)
	if err != nil {
		return Account{}, err
	}
	limit.CutoffUpload, err = optionalCounter(cutUp)
	if err != nil {
		return Account{}, err
	}
	limit.CutoffDownload, err = optionalCounter(cutDown)
	if err != nil {
		return Account{}, err
	}
	limit.LateUpload, err = optionalCounter(lateUp)
	if err != nil {
		return Account{}, err
	}
	limit.LateDownload, err = optionalCounter(lateDown)
	if err != nil {
		return Account{}, err
	}
	rate, err := optionalCounter(speed)
	if err != nil || rate != nil && *rate > 100000000 {
		return Account{}, openvpn.ErrInvalid
	}
	if rate != nil && *rate == 0 {
		rate = nil
	}
	if otherUp < 0 || otherDown < 0 {
		return Account{}, openvpn.ErrInvalid
	}
	limit.OtherUpload, limit.OtherDownload = otherUp, otherDown
	return Account{Name: resource, Enabled: true, Active: true, Speed: rate, Limit: limit}, nil
}

func limitFor(volume *int64, expiryType string, expiryAt *time.Time, expiryDays *int64, created time.Time, now int64) (openvpn.Limit, error) {
	if now < 0 || now > maxUnix {
		return openvpn.Limit{}, openvpn.ErrInvalid
	}
	limit := openvpn.Limit{Volume: volume, Now: now}
	switch expiryType {
	case "none":
		if expiryDays != nil || expiryAt != nil {
			return openvpn.Limit{}, openvpn.ErrInvalid
		}
	case "fixed":
		if expiryAt == nil || expiryDays != nil {
			return openvpn.Limit{}, openvpn.ErrInvalid
		}
		deadline := expiryAt.Round(time.Microsecond).Unix()
		if deadline < 1 || deadline > maxUnix {
			return openvpn.Limit{}, openvpn.ErrInvalid
		}
		limit.Deadline = deadline
	case "duration_days":
		if expiryAt != nil || expiryDays == nil || created.IsZero() || *expiryDays < 1 || *expiryDays > 3650 || created.Unix() > maxUnix-*expiryDays*86400 {
			return openvpn.Limit{}, openvpn.ErrInvalid
		}
		limit.Deadline = created.Unix() + *expiryDays*86400
	case "first_connection":
		if expiryAt != nil || expiryDays == nil || *expiryDays < 1 || *expiryDays > 3650 {
			return openvpn.Limit{}, openvpn.ErrInvalid
		}
	default:
		return openvpn.Limit{}, openvpn.ErrInvalid
	}
	return limit, nil
}

func optionalCounter(text string) (*int64, error) {
	if text == "" {
		return nil, nil
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < 0 || strconv.FormatInt(value, 10) != text {
		return nil, openvpn.ErrInvalid
	}
	return &value, nil
}

func optionalTime(text string) (*time.Time, error) {
	if text == "" {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		parsed, err = time.Parse(time.RFC3339, text)
	}
	if err != nil {
		return nil, openvpn.ErrInvalid
	}
	parsed = parsed.UTC()
	return &parsed, nil
}
