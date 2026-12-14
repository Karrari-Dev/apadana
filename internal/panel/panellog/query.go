package panellog

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type AuditRow struct {
	ID         int64
	Actor      *int64
	ActorName  *string
	Action     string
	TargetType string
	TargetID   *string
	IP         *string
	Agent      *string
	Meta       json.RawMessage
	Created    time.Time
}

type EventRow struct {
	ID       int64
	Severity string
	Source   string
	Logger   *string
	Message  string
	Context  json.RawMessage
	Created  time.Time
}

type AuditFilter struct {
	Limit                int
	Cursor               *int64
	Actor                *int64
	Action, Type, Target string
	From, To             *time.Time
}

type EventFilter struct {
	Limit                    int
	Cursor                   *int64
	Severity, Source, Search string
	From, To                 *time.Time
}

func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]AuditRow, error) {
	limit := bound(f.Limit)
	args := []any{}
	where := []string{}
	add := func(sql string, value any) {
		args = append(args, value)
		where = append(where, strings.ReplaceAll(sql, "?", "$"+itoa(len(args))))
	}
	if f.Cursor != nil {
		add("a.id < ?", *f.Cursor)
	}
	if f.Actor != nil {
		add("a.actor_user_id = ?", *f.Actor)
	}
	if f.Action != "" {
		add("a.action = ?", f.Action)
	}
	if f.Type != "" {
		add("a.target_type = ?", f.Type)
	}
	if f.Target != "" {
		add("a.target_id = ?", f.Target)
	}
	if f.From != nil {
		add("a.created_at >= ?", *f.From)
	}
	if f.To != nil {
		add("a.created_at <= ?", *f.To)
	}
	query := `SELECT a.id,a.actor_user_id,u.username,a.action,a.target_type,a.target_id,a.ip_address,a.user_agent,a.metadata,a.created_at FROM audit_logs a LEFT JOIN identity_admins u ON u.id=a.actor_user_id`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit+1)
	query += " ORDER BY a.id DESC LIMIT $" + itoa(len(args))
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectAudit(rows)
}

func (s *Store) ListEvents(ctx context.Context, f EventFilter) ([]EventRow, error) {
	limit := bound(f.Limit)
	args := []any{}
	where := []string{}
	add := func(sql string, value any) {
		args = append(args, value)
		where = append(where, strings.ReplaceAll(sql, "?", "$"+itoa(len(args))))
	}
	if f.Cursor != nil {
		add("id < ?", *f.Cursor)
	}
	if f.Severity != "" {
		add("severity = ?", f.Severity)
	}
	if f.Source != "" {
		add("source = ?", f.Source)
	}
	if f.Search != "" {
		add("message ILIKE ? ESCAPE '\\'", "%"+strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(f.Search)+"%")
	}
	if f.From != nil {
		add("created_at >= ?", *f.From)
	}
	if f.To != nil {
		add("created_at <= ?", *f.To)
	}
	query := `SELECT id,severity,source,logger_name,message,context,created_at FROM panel_events`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit+1)
	query += " ORDER BY id DESC LIMIT $" + itoa(len(args))
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectEvents(rows)
}

func (s *Store) Summary(ctx context.Context, hours int) (window, errors, warns, infos int, err error) {
	if hours < 1 || hours > 168 {
		hours = 168
	}
	rows, err := s.pool.Query(ctx, `SELECT severity, count(*) FROM panel_events WHERE created_at >= clock_timestamp()-make_interval(hours => $1) GROUP BY severity`, hours)
	if err != nil {
		return hours, 0, 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var severity string
		var count int
		if err = rows.Scan(&severity, &count); err != nil {
			return hours, 0, 0, 0, err
		}
		switch severity {
		case "error":
			errors = count
		case "warn":
			warns = count
		case "info":
			infos = count
		}
	}
	return hours, errors, warns, infos, rows.Err()
}

func (s *Store) PurgeAudit(ctx context.Context, older *int) (int, error) {
	return s.purge(ctx, "audit_logs", "", older)
}

func (s *Store) PurgeEvents(ctx context.Context, severity string, older *int) (int, error) {
	if severity != "" && severity != "error" && severity != "warn" && severity != "info" {
		return 0, ErrInvalid
	}
	return s.purge(ctx, "panel_events", severity, older)
}

func (s *Store) purge(ctx context.Context, table, severity string, older *int) (int, error) {
	if older != nil && (*older < 1 || *older > 3650) {
		return 0, ErrInvalid
	}
	query := `DELETE FROM ` + table + ` WHERE id IN (SELECT id FROM ` + table
	args := []any{}
	filters := []string{}
	if severity != "" {
		args = append(args, severity)
		filters = append(filters, "severity=$1")
	}
	if older != nil {
		args = append(args, *older)
		filters = append(filters, "created_at < clock_timestamp()-make_interval(days => $"+itoa(len(args))+")")
	}
	if len(filters) > 0 {
		query += " WHERE " + strings.Join(filters, " AND ")
	}
	query += " ORDER BY id LIMIT 5000)"
	tag, err := s.pool.Exec(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func collectAudit(rows pgx.Rows) ([]AuditRow, error) {
	out := []AuditRow{}
	for rows.Next() {
		var row AuditRow
		if err := rows.Scan(&row.ID, &row.Actor, &row.ActorName, &row.Action, &row.TargetType, &row.TargetID, &row.IP, &row.Agent, &row.Meta, &row.Created); err != nil {
			return nil, err
		}
		if len(row.Meta) == 0 {
			row.Meta = []byte(`{}`)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func collectEvents(rows pgx.Rows) ([]EventRow, error) {
	out := []EventRow{}
	for rows.Next() {
		var row EventRow
		if err := rows.Scan(&row.ID, &row.Severity, &row.Source, &row.Logger, &row.Message, &row.Context, &row.Created); err != nil {
			return nil, err
		}
		if len(row.Context) == 0 {
			row.Context = []byte(`{}`)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func bound(limit int) int {
	if limit < 1 {
		return 100
	}
	if limit > 500 {
		return 500
	}
	return limit
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}
