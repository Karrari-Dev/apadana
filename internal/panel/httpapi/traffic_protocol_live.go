package httpapi

import (
	"context"
	"net/http"
)

type ProtocolUsageSource interface {
	ProtocolUsage() map[string]map[string][2]int64
}

func SetTrafficProtocolUsage(h http.Handler, source ProtocolUsageSource) {
	if t, ok := h.(*trafficHandler); ok && source != nil {
		t.usage = source
	}
}

func addProtocolUsage(raw map[string]trafficPair, usage map[string][2]int64) error {
	for protocol, pair := range usage {
		if pair[0] < 0 || pair[1] < 0 {
			return errTrafficRange
		}
		current := raw[protocol]
		var err error
		if current.rx, err = addTraffic(current.rx, pair[1]); err != nil {
			return err
		}
		if current.tx, err = addTraffic(current.tx, pair[0]); err != nil {
			return err
		}
		raw[protocol] = current
	}
	return nil
}

func (h *trafficHandler) ownerProtocolUsage(ctx context.Context, owner int64, raw map[string]trafficPair) error {
	if h == nil || h.usage == nil {
		return nil
	}
	usage := h.usage.ProtocolUsage()
	if len(usage) == 0 {
		return nil
	}
	ids := make([]string, 0, len(usage))
	for id := range usage {
		ids = append(ids, id)
	}
	rows, err := h.queryer().Query(ctx, `SELECT resource_id::text FROM user_accounts WHERE owner_id=$1 AND NOT deleted AND resource_id::text = ANY($2::text[])`, owner, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return err
		}
		if err = addProtocolUsage(raw, usage[id]); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (h *trafficHandler) userProtocolUsage(resource string, raw map[string]trafficPair) error {
	if h == nil || h.usage == nil {
		return nil
	}
	return addProtocolUsage(raw, h.usage.ProtocolUsage()[resource])
}
