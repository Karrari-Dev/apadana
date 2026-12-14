package panellog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrInvalid = errors.New("invalid log")

type Audit struct {
	Actor                      int64
	Action, TargetType, Target string
	IP, Agent                  string
	Meta                       map[string]any
}

type Event struct {
	Severity, Source, Logger, Message string
	Context                           map[string]any
}

type Store struct {
	pool *pgxpool.Pool
	mu   sync.Mutex
	seen map[string]time.Time
}

func New(pool *pgxpool.Pool) (*Store, error) {
	if pool == nil {
		return nil, ErrInvalid
	}
	return &Store{pool: pool, seen: map[string]time.Time{}}, nil
}

func (s *Store) RecordAudit(ctx context.Context, item Audit) error {
	if s == nil || ctx == nil || !validName(item.Action, 96) || !validName(item.TargetType, 64) {
		return ErrInvalid
	}
	if item.Target != "" && !validName(item.Target, 96) {
		return ErrInvalid
	}
	meta := item.Meta
	if meta == nil {
		meta = map[string]any{}
	}
	body, err := json.Marshal(meta)
	if err != nil || len(body) > 4000 {
		return ErrInvalid
	}
	ip := clip(item.IP, 64)
	agent := clip(item.Agent, 512)
	var actor any
	if item.Actor > 0 {
		actor = item.Actor
	}
	var target any
	if item.Target != "" {
		target = item.Target
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO audit_logs(actor_user_id,action,target_type,target_id,ip_address,user_agent,metadata) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb)`, actor, item.Action, item.TargetType, target, emptyNil(ip), emptyNil(agent), body)
	return err
}

func (s *Store) RecordEvent(ctx context.Context, item Event) error {
	if item.Severity != "error" {
		return nil
	}
	if s == nil || ctx == nil || !knownSource(item.Source) {
		return ErrInvalid
	}
	message := clean(item.Message, 4000)
	if message == "" {
		return nil
	}
	raw := item.Severity + "|" + item.Source + "|" + clip(message, 240)
	sum := sha256.Sum256([]byte(raw))
	fp := hex.EncodeToString(sum[:])
	if s.recent(fp) {
		return nil
	}
	var existing int64
	err := s.pool.QueryRow(ctx, `SELECT id FROM panel_events WHERE fingerprint=$1 AND created_at>=clock_timestamp()-interval '30 minutes' LIMIT 1`, fp).Scan(&existing)
	if err == nil {
		s.remember(fp)
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	body, err := json.Marshal(item.Context)
	if err != nil || len(body) > 4000 || string(body) == "null" {
		body = []byte(`{}`)
	}
	var logger any
	if name := clip(item.Logger, 128); name != "" {
		logger = name
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO panel_events(severity,source,logger_name,message,context,fingerprint) VALUES($1,$2,$3,$4,$5::jsonb,$6)`, item.Severity, item.Source, logger, message, body, fp)
	if err == nil {
		s.remember(fp)
	}
	return err
}

func (s *Store) OpenError(ctx context.Context, item Problem) error {
	if s == nil || ctx == nil || item.Key == "" || !knownSource(item.Source) {
		return ErrInvalid
	}
	message := clean(item.Message, 4000)
	if message == "" {
		return nil
	}
	name := OpenName(item.Key)
	body := []byte(`{}`)
	tag, err := s.pool.Exec(ctx, `UPDATE panel_events SET severity='error', source=$2, message=$3, context=$4::jsonb, created_at=clock_timestamp() WHERE logger_name=$1`, name, item.Source, message, body)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		return nil
	}
	sum := sha256.Sum256([]byte(name))
	_, err = s.pool.Exec(ctx, `INSERT INTO panel_events(severity,source,logger_name,message,context,fingerprint) VALUES('error',$1,$2,$3,$4::jsonb,$5)`, item.Source, name, message, body, hex.EncodeToString(sum[:]))
	return err
}

func (s *Store) ClearError(ctx context.Context, key string) error {
	if s == nil || ctx == nil || key == "" {
		return ErrInvalid
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM panel_events WHERE logger_name=$1`, OpenName(key))
	return err
}

func (s *Store) ClearStale(ctx context.Context, names []string) error {
	if s == nil || ctx == nil {
		return ErrInvalid
	}
	if names == nil {
		names = []string{}
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM panel_events WHERE COALESCE(logger_name, '') <> 'open:backup' AND NOT (COALESCE(logger_name, '') = ANY($1))`, names)
	return err
}

func (s *Store) recent(fp string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for key, seen := range s.seen {
		if now.Sub(seen) > 2*time.Minute {
			delete(s.seen, key)
		}
	}
	seen, ok := s.seen[fp]
	return ok && now.Sub(seen) < 2*time.Minute
}

func (s *Store) remember(fp string) {
	s.mu.Lock()
	s.seen[fp] = time.Now()
	s.mu.Unlock()
}

func (s *Store) State(ctx context.Context, key string) (string, error) {
	var value string
	err := s.pool.QueryRow(ctx, `SELECT state_value FROM panel_runtime_state WHERE state_key=$1`, key).Scan(&value)
	return value, err
}

func (s *Store) SetState(ctx context.Context, key, value string) error {
	if !validName(key, 64) || len(value) > 4000 {
		return ErrInvalid
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO panel_runtime_state(state_key,state_value) VALUES($1,$2) ON CONFLICT(state_key) DO UPDATE SET state_value=EXCLUDED.state_value`, key, value)
	return err
}

func (s *Store) MarkBackupRun(ctx context.Context, moment time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE panel_settings SET telegram_backup_last_run_at=$1 WHERE id=1`, moment.UTC())
	return err
}

func (s *Store) LastBackupRun(ctx context.Context) (time.Time, bool, error) {
	var moment *time.Time
	err := s.pool.QueryRow(ctx, `SELECT telegram_backup_last_run_at FROM panel_settings WHERE id=1`).Scan(&moment)
	if err != nil || moment == nil {
		return time.Time{}, false, err
	}
	return moment.UTC(), true, nil
}

func (s *Store) Retain(ctx context.Context) {
	if s == nil || ctx == nil {
		return
	}
	s.drain(ctx, `DELETE FROM panel_events WHERE id IN (SELECT id FROM panel_events WHERE created_at < clock_timestamp()-interval '30 days' ORDER BY id LIMIT 5000)`)
	s.drain(ctx, `DELETE FROM audit_logs WHERE id IN (SELECT id FROM audit_logs WHERE created_at < clock_timestamp()-interval '90 days' ORDER BY id LIMIT 5000)`)
}

func (s *Store) drain(ctx context.Context, query string) {
	for range 50 {
		if ctx.Err() != nil {
			return
		}
		tag, err := s.pool.Exec(ctx, query)
		if err != nil || tag.RowsAffected() == 0 {
			return
		}
	}
}

func (s *Store) Claim(key string, until time.Time) bool {
	if s == nil || key == "" || !until.After(time.Now()) {
		return true
	}
	sum := sha256.Sum256([]byte("alert:" + key))
	id := hex.EncodeToString(sum[:])
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var stored string
	err := s.pool.QueryRow(ctx, `INSERT INTO panel_runtime_state(state_key, state_value) VALUES ($1, $2)
ON CONFLICT (state_key) DO UPDATE SET state_value=EXCLUDED.state_value
WHERE panel_runtime_state.state_value::timestamptz <= clock_timestamp()
RETURNING state_key`, id, until.UTC().Format(time.RFC3339)).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return false
	}
	return err == nil
}

func (s *Store) Drop(key string) {
	if s == nil || key == "" {
		return
	}
	sum := sha256.Sum256([]byte("alert:" + key))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = s.pool.Exec(ctx, `DELETE FROM panel_runtime_state WHERE state_key=$1`, hex.EncodeToString(sum[:]))
}

func knownSource(value string) bool {
	switch value {
	case "panel", "agent", "collector", "sync", "openvpn", "wireguard", "anyconnect", "l2tp":
		return true
	default:
		return false
	}
}

func validName(value string, max int) bool {
	return value != "" && len(value) <= max && !strings.ContainsAny(value, "\r\n")
}

func clip(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) > max {
		return value[:max]
	}
	return value
}

func emptyNil(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func clean(value string, max int) string {
	var b strings.Builder
	for _, r := range value {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			b.WriteRune(r)
		}
	}
	return clip(b.String(), max)
}
