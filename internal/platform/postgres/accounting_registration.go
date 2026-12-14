package postgres

import (
	"context"
	"encoding/json"
	"sort"

	"apadana.local/apadana/internal/domain/accounting"
	"github.com/jackc/pgx/v5"
)

type CounterRegistration struct {
	Binding  CounterBinding
	Baseline accounting.Sample
}
type registrationRow struct {
	Lifetime      string `json:"lifetime"`
	NodeID        string `json:"node_id"`
	UserID        string `json:"user_id"`
	Protocol      string `json:"protocol"`
	Sequence      int64  `json:"sequence"`
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
	Terminal      bool   `json:"terminal"`
}

func (s *AccountingStore) RegisterLifetimeBatch(ctx context.Context, in []CounterRegistration) ([]bool, error) {
	if s == nil || s.pool == nil || ctx == nil || len(in) == 0 || len(in) > 256 {
		return nil, accounting.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(in))
	for _, r := range in {
		b, v := r.Binding, r.Baseline
		if !validID(b.NodeID) || !validID(b.UserID) || !validCounterProtocol(b.Protocol) || b.Lifetime != v.Lifetime || !validCounterSample(v) || seen[b.Lifetime] {
			return nil, accounting.ErrInvalid
		}
		seen[b.Lifetime] = true
	}
	var out []bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { var err error; out, err = s.RegisterLifetimeBatchTx(ctx, tx, in); return err })
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *AccountingStore) RegisterLifetimeBatchTx(ctx context.Context, tx pgx.Tx, registrations []CounterRegistration) ([]bool, error) {
	if s == nil || s.pool == nil || tx == nil || ctx == nil || len(registrations) == 0 || len(registrations) > 256 {
		return nil, accounting.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	byID := make(map[string]CounterRegistration, len(registrations))
	ids := make([]string, 0, len(registrations))
	payload := make([]registrationRow, 0, len(registrations))
	for _, r := range registrations {
		b, v := r.Binding, r.Baseline
		if !validID(b.NodeID) || !validID(b.UserID) || !validCounterProtocol(b.Protocol) || b.Lifetime != v.Lifetime || !validCounterSample(v) {
			return nil, accounting.ErrInvalid
		}
		if _, ok := byID[b.Lifetime]; ok {
			return nil, accounting.ErrInvalid
		}
		byID[b.Lifetime] = r
		ids = append(ids, b.Lifetime)
		payload = append(payload, registrationRow{b.Lifetime, b.NodeID, b.UserID, b.Protocol, v.Sequence, v.UploadBytes, v.DownloadBytes, v.Terminal})
	}
	sort.Strings(ids)
	sort.Slice(payload, func(i, j int) bool { return payload[i].Lifetime < payload[j].Lifetime })
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, accounting.ErrInvalid
	}
	created := make(map[string]bool, len(payload))
	err = func() error {
		rows, err := tx.Query(ctx, `INSERT INTO accounting_lifetimes(lifetime,node_id,user_id,protocol,baseline_sequence,baseline_upload_bytes,baseline_download_bytes,baseline_terminal,sequence,upload_bytes,download_bytes,terminal)
 SELECT lifetime,node_id::uuid,user_id::uuid,protocol,sequence,upload_bytes,download_bytes,terminal,sequence,upload_bytes,download_bytes,terminal
 FROM jsonb_to_recordset($1::jsonb) AS v(lifetime text,node_id text,user_id text,protocol text,sequence bigint,upload_bytes bigint,download_bytes bigint,terminal boolean)
 ORDER BY lifetime COLLATE "C" ON CONFLICT(lifetime) DO NOTHING RETURNING lifetime`, raw)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err = rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			created[id] = true
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT lifetime,node_id::text,user_id::text,protocol,baseline_sequence,baseline_upload_bytes,baseline_download_bytes,baseline_terminal FROM accounting_lifetimes WHERE lifetime=ANY($1::text[]) ORDER BY lifetime COLLATE "C" FOR UPDATE`, ids)
		if err != nil {
			return err
		}
		n := 0
		for rows.Next() {
			var b CounterBinding
			var v accounting.Sample
			if err = rows.Scan(&b.Lifetime, &b.NodeID, &b.UserID, &b.Protocol, &v.Sequence, &v.UploadBytes, &v.DownloadBytes, &v.Terminal); err != nil {
				rows.Close()
				return err
			}
			v.Lifetime = b.Lifetime
			r, ok := byID[b.Lifetime]
			if !ok || b != r.Binding || v != r.Baseline {
				rows.Close()
				return ErrCounterBindingConflict
			}
			n++
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if n != len(ids) {
			return ErrAccountingInvariant
		}
		if len(created) == 0 {
			return nil
		}

		if _, err = tx.Exec(ctx, `INSERT INTO accounting_user_totals(user_id)
 SELECT DISTINCT user_id::uuid FROM jsonb_to_recordset($1::jsonb) AS v(user_id text) ORDER BY user_id::uuid ON CONFLICT(user_id) DO NOTHING`, raw); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO accounting_protocol_totals(user_id,protocol)
 SELECT DISTINCT user_id::uuid,protocol FROM jsonb_to_recordset($1::jsonb) AS v(user_id text,protocol text) ORDER BY user_id::uuid,protocol ON CONFLICT(user_id,protocol) DO NOTHING`, raw)
		return err
	}()
	if err != nil {
		return nil, err
	}
	out := make([]bool, len(registrations))
	for i, r := range registrations {
		out[i] = created[r.Binding.Lifetime]
	}
	return out, nil
}
