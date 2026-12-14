package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strings"
	"unicode/utf8"

	"apadana.local/apadana/internal/domain/accounting"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrCounterBindingConflict = errors.New("counter registration conflicts with immutable binding or baseline")
	ErrCounterNotRegistered   = errors.New("counter lifetime is not registered")
	ErrCounterOwnership       = errors.New("counter lifetime belongs to another node")
	ErrAccountingOverflow     = errors.New("accounting total exceeds supported integer range")
	ErrAccountingInvariant    = errors.New("registered accounting totals are missing")
)

type CounterBinding struct {
	Lifetime string
	NodeID   string
	UserID   string
	Protocol string
}

type Receipt struct {
	Sample     accounting.Sample
	Checkpoint accounting.Sample
	Credit     accounting.Credit
	Duplicate  bool
	Stale      bool
}

type AccountingStore struct{ pool *pgxpool.Pool }

func NewAccountingStore(pool *pgxpool.Pool) *AccountingStore { return &AccountingStore{pool: pool} }

func validCounterSample(sample accounting.Sample) bool {
	if !utf8.ValidString(sample.Lifetime) || strings.ContainsRune(sample.Lifetime, '\x00') {
		return false
	}
	_, err := accounting.Advance(nil, sample)
	return err == nil
}

func validCounterProtocol(protocol string) bool {
	switch protocol {
	case "openvpn", "wireguard", "ocserv", "l2tp":
		return true
	}
	return false
}

func (s *AccountingStore) RegisterLifetime(ctx context.Context, binding CounterBinding, baseline accounting.Sample) (bool, error) {
	created, err := s.RegisterLifetimeBatch(ctx, []CounterRegistration{{Binding: binding, Baseline: baseline}})
	if err != nil {
		return false, err
	}
	return created[0], nil
}

type counterState struct {
	binding    CounterBinding
	checkpoint accounting.Sample
}

type totalKey struct{ userID, protocol string }

type counterUpdate struct {
	Lifetime      string `json:"lifetime"`
	Sequence      int64  `json:"sequence"`
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
	Terminal      bool   `json:"terminal"`
}

type totalCredit struct {
	UserID        string `json:"user_id"`
	Protocol      string `json:"protocol"`
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
}

func addCredit(existing, delta accounting.Credit) (accounting.Credit, error) {
	if delta.UploadBytes > math.MaxInt64-existing.UploadBytes || delta.DownloadBytes > math.MaxInt64-existing.DownloadBytes {
		return accounting.Credit{}, ErrAccountingOverflow
	}
	return accounting.Credit{UploadBytes: existing.UploadBytes + delta.UploadBytes, DownloadBytes: existing.DownloadBytes + delta.DownloadBytes}, nil
}

func (s *AccountingStore) IngestBatch(ctx context.Context, authenticatedNodeID string, samples []accounting.Sample) ([]Receipt, error) {
	if !validID(authenticatedNodeID) || len(samples) == 0 || len(samples) > 256 {
		return nil, accounting.ErrInvalid
	}
	unique := make(map[string]bool, len(samples))
	for _, sample := range samples {
		if !validCounterSample(sample) {
			return nil, accounting.ErrInvalid
		}
		unique[sample.Lifetime] = true
	}
	lifetimes := make([]string, 0, len(unique))
	for lifetime := range unique {
		lifetimes = append(lifetimes, lifetime)
	}
	sort.Strings(lifetimes)
	receipts := make([]Receipt, 0, len(samples))
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		receipts = receipts[:0]
		states, err := lockCounterStates(ctx, tx, lifetimes, authenticatedNodeID)
		if err != nil {
			return err
		}
		dirty := make(map[string]bool, len(states))
		userCredits := make(map[string]accounting.Credit)
		protocolCredits := make(map[totalKey]accounting.Credit)
		type creditedSample struct {
			lifetime, user, protocol string
			previous, next           accounting.Sample
			credit                   accounting.Credit
		}
		credited := make([]creditedSample, 0, len(samples))
		for _, sample := range samples {
			state, registered := states[sample.Lifetime]
			if !registered {

				receipts = append(receipts, Receipt{Sample: sample, Checkpoint: sample, Stale: true})
				continue
			}
			previous := state.checkpoint
			result, err := accounting.Advance(&state.checkpoint, sample)
			if err != nil {
				return err
			}
			receipts = append(receipts, Receipt{Sample: sample, Checkpoint: result.Checkpoint, Credit: result.Credit, Duplicate: result.Duplicate, Stale: result.Stale})
			if result.Checkpoint != state.checkpoint {
				dirty[sample.Lifetime] = true
				state.checkpoint = result.Checkpoint
				states[sample.Lifetime] = state
			}
			if result.Credit == (accounting.Credit{}) {
				continue
			}
			user := state.binding.UserID
			key := totalKey{user, state.binding.Protocol}
			userCredits[user], err = addCredit(userCredits[user], result.Credit)
			if err != nil {
				return err
			}
			protocolCredits[key], err = addCredit(protocolCredits[key], result.Credit)
			if err != nil {
				return err
			}
			credited = append(credited, creditedSample{sample.Lifetime, user, state.binding.Protocol, previous, sample, result.Credit})
		}
		users, protocols := sortedCounterCredits(userCredits, protocolCredits)
		if err := lockCounterTotals(ctx, tx, users, protocols); err != nil {
			return err
		}
		fences, err := loadBillingFences(ctx, tx, lifetimes)
		if err != nil {
			return err
		}
		lateByUser := map[string]accounting.Credit{}
		lateByProtocol := map[totalKey]accounting.Credit{}
		for _, event := range credited {
			found, fenced := fences[event.lifetime]
			var fence *accounting.Fence
			if fenced {
				fence = &found
			}
			late, err := accounting.Classify(&event.previous, event.next, fence)
			if err != nil {
				return err
			}
			if fenced && accounting.ExcludedAfterReset(event.protocol, event.credit) {
				late = event.credit
			}
			if late.UploadBytes > event.credit.UploadBytes || late.DownloadBytes > event.credit.DownloadBytes {
				return ErrBillingConflict
			}
			if late == (accounting.Credit{}) {
				continue
			}
			lateByUser[event.user], err = addCredit(lateByUser[event.user], late)
			if err != nil {
				return err
			}
			key := totalKey{event.user, event.protocol}
			lateByProtocol[key], err = addCredit(lateByProtocol[key], late)
			if err != nil {
				return err
			}
		}
		if len(dirty) != 0 {
			updates := make([]counterUpdate, 0, len(dirty))
			for _, lifetime := range lifetimes {
				if !dirty[lifetime] {
					continue
				}
				v := states[lifetime].checkpoint
				updates = append(updates, counterUpdate{v.Lifetime, v.Sequence, v.UploadBytes, v.DownloadBytes, v.Terminal})
			}
			body, err := json.Marshal(updates)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE accounting_lifetimes AS t SET sequence=v.sequence,upload_bytes=v.upload_bytes,download_bytes=v.download_bytes,terminal=v.terminal,updated_at=clock_timestamp()
 FROM jsonb_to_recordset($1::jsonb) AS v(lifetime text,sequence bigint,upload_bytes bigint,download_bytes bigint,terminal boolean)
 WHERE t.lifetime=v.lifetime`, body); err != nil {
				return err
			}
		}
		if err = applyCounterCredits(ctx, tx, users, protocols, lateByUser); err != nil {
			return err
		}
		if err = applyBillingLate(ctx, tx, lateByUser); err != nil {
			return err
		}
		_, late := sortedCounterCredits(nil, lateByProtocol)
		return applyProtocolBillingLate(ctx, tx, late)
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "22003" {
			return nil, ErrAccountingOverflow
		}
		return nil, err
	}
	return receipts, nil
}

func lockCounterStates(ctx context.Context, tx pgx.Tx, lifetimes []string, nodeID string) (map[string]counterState, error) {
	rows, err := tx.Query(ctx, `SELECT lifetime,node_id::text,user_id::text,protocol,sequence,upload_bytes,download_bytes,terminal
 FROM accounting_lifetimes WHERE lifetime=ANY($1::text[]) ORDER BY lifetime COLLATE "C" FOR UPDATE`, lifetimes)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	states := make(map[string]counterState, len(lifetimes))
	for rows.Next() {
		var v counterState
		if err := rows.Scan(&v.binding.Lifetime, &v.binding.NodeID, &v.binding.UserID, &v.binding.Protocol, &v.checkpoint.Sequence, &v.checkpoint.UploadBytes, &v.checkpoint.DownloadBytes, &v.checkpoint.Terminal); err != nil {
			return nil, err
		}
		if v.binding.NodeID != nodeID {
			return nil, ErrCounterOwnership
		}
		v.checkpoint.Lifetime = v.binding.Lifetime
		states[v.binding.Lifetime] = v
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return states, nil
}

func sortedCounterCredits(users map[string]accounting.Credit, protocols map[totalKey]accounting.Credit) ([]totalCredit, []totalCredit) {
	u := make([]totalCredit, 0, len(users))
	p := make([]totalCredit, 0, len(protocols))
	for id, credit := range users {
		u = append(u, totalCredit{UserID: id, UploadBytes: credit.UploadBytes, DownloadBytes: credit.DownloadBytes})
	}
	for key, credit := range protocols {
		p = append(p, totalCredit{UserID: key.userID, Protocol: key.protocol, UploadBytes: credit.UploadBytes, DownloadBytes: credit.DownloadBytes})
	}
	sort.Slice(u, func(i, j int) bool { return u[i].UserID < u[j].UserID })
	sort.Slice(p, func(i, j int) bool {
		return p[i].UserID < p[j].UserID || p[i].UserID == p[j].UserID && p[i].Protocol < p[j].Protocol
	})
	return u, p
}

func lockCounterTotals(ctx context.Context, tx pgx.Tx, users, protocols []totalCredit) error {
	if len(users) == 0 {
		return nil
	}
	ids := make([]string, len(users))
	for i, credit := range users {
		ids[i] = credit.UserID
	}
	rows, err := tx.Query(ctx, `SELECT t.user_id::text FROM accounting_user_totals t WHERE t.user_id=ANY($1::uuid[]) ORDER BY t.user_id FOR UPDATE`, ids)
	if err != nil {
		return err
	}
	count := 0
	for rows.Next() {
		count++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if count != len(users) {
		return ErrAccountingInvariant
	}
	body, err := json.Marshal(protocols)
	if err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `SELECT t.user_id::text,t.protocol FROM accounting_protocol_totals t
 JOIN jsonb_to_recordset($1::jsonb) AS v(user_id uuid,protocol text) ON t.user_id=v.user_id AND t.protocol=v.protocol
 ORDER BY t.user_id,t.protocol COLLATE "C" FOR UPDATE OF t`, body)
	if err != nil {
		return err
	}
	count = 0
	for rows.Next() {
		count++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if count != len(protocols) {
		return ErrAccountingInvariant
	}
	return nil
}

var AfterResellerUsage func(context.Context, pgx.Tx, []byte) error

func applyCounterCredits(ctx context.Context, tx pgx.Tx, users, protocols []totalCredit, late map[string]accounting.Credit) error {
	if len(users) == 0 {
		return nil
	}
	body, err := json.Marshal(users)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE accounting_user_totals t SET upload_bytes=t.upload_bytes+v.upload_bytes,download_bytes=t.download_bytes+v.download_bytes
 FROM jsonb_to_recordset($1::jsonb) AS v(user_id uuid,upload_bytes bigint,download_bytes bigint) WHERE t.user_id=v.user_id`, body); err != nil {
		return err
	}
	dayBody := body
	if len(late) != 0 {
		dayCredits := append([]totalCredit(nil), users...)
		for i := range dayCredits {
			delta := late[dayCredits[i].UserID]
			dayCredits[i].UploadBytes -= delta.UploadBytes
			dayCredits[i].DownloadBytes -= delta.DownloadBytes
			if dayCredits[i].UploadBytes < 0 || dayCredits[i].DownloadBytes < 0 {
				return ErrBillingConflict
			}
		}
		dayBody, err = json.Marshal(dayCredits)
		if err != nil {
			return err
		}
	}
	if _, err = tx.Exec(ctx, `INSERT INTO accounting_traffic_days(user_id,bucket_date,rx_bytes,tx_bytes)
 SELECT v.user_id,(clock_timestamp() AT TIME ZONE 'UTC')::date,v.download_bytes,v.upload_bytes
 FROM jsonb_to_recordset($1::jsonb) AS v(user_id uuid,upload_bytes bigint,download_bytes bigint)
 WHERE v.upload_bytes>0 OR v.download_bytes>0
 ON CONFLICT (user_id,bucket_date) DO UPDATE SET rx_bytes=accounting_traffic_days.rx_bytes+EXCLUDED.rx_bytes, tx_bytes=accounting_traffic_days.tx_bytes+EXCLUDED.tx_bytes`, dayBody); err != nil {
		return err
	}
	if AfterResellerUsage != nil {
		if err = AfterResellerUsage(ctx, tx, body); err != nil {
			return err
		}
	}
	body, err = json.Marshal(protocols)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE accounting_protocol_totals t SET upload_bytes=t.upload_bytes+v.upload_bytes,download_bytes=t.download_bytes+v.download_bytes
 FROM jsonb_to_recordset($1::jsonb) AS v(user_id uuid,protocol text,upload_bytes bigint,download_bytes bigint)
 WHERE t.user_id=v.user_id AND t.protocol=v.protocol`, body)
	return err
}
