package identity

import (
	"context"
	"crypto/sha256"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const failureWindow = 5 * time.Minute

type attemptRule struct {
	kind  string
	limit int
	lock  time.Duration
}

func attemptRules(route string) []attemptRule {
	if route == "setup" {
		return []attemptRule{{"pair", 3, 10 * time.Minute}}
	}
	return []attemptRule{{"pair", 5, 15 * time.Minute}, {"account", 20, 30 * time.Minute}}
}

func attemptSubject(route, kind string, client netip.Addr, username string) []byte {
	name := strings.ToLower(strings.TrimSpace(username))
	if route == "setup" {
		name = "setup"
	}
	text := "apadana.identity.failures.v1\x00" + kind + "\x00" + name
	if kind == "pair" {
		text += "\x00" + client.Unmap().String()
	}
	sum := sha256.Sum256([]byte(text))
	return sum[:]
}

func validAttempt(route string, client netip.Addr, username string) bool {
	return (route == "setup" || route == "login" || route == "credentials") && client.IsValid() && client.Zone() == "" && validUsername(username)
}

func (s *Store) CheckAttempt(ctx context.Context, route string, client netip.Addr, username string) (time.Duration, error) {
	if err := s.valid(ctx); err != nil {
		return 0, err
	}
	if !validAttempt(route, client, username) {
		return 0, ErrInvalid
	}
	var remaining time.Duration
	for _, rule := range attemptRules(route) {
		var seconds float64
		err := s.pool.QueryRow(ctx, `SELECT extract(epoch FROM locked_until-clock_timestamp())::float8 FROM identity_login_failures WHERE route=$1 AND kind=$2 AND subject=$3 AND locked_until>clock_timestamp()`, route, rule.kind, attemptSubject(route, rule.kind, client, username)).Scan(&seconds)
		if err == pgx.ErrNoRows {
			continue
		}
		if err != nil {
			return 0, dbError(ctx, err)
		}
		if wait := time.Duration(seconds * float64(time.Second)); wait > remaining {
			remaining = wait
		}
	}
	if remaining > 0 {
		return remaining, ErrRateLimited
	}
	return 0, nil
}

func (s *Store) RecordFailure(ctx context.Context, route string, client netip.Addr, username string) error {
	if err := s.valid(ctx); err != nil {
		return err
	}
	if !validAttempt(route, client, username) {
		return ErrInvalid
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		now, err := dbNow(ctx, tx)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `DELETE FROM identity_login_failures WHERE window_start<$1 AND (locked_until IS NULL OR locked_until<=$2)`, now.Add(-failureWindow), now); err != nil {
			return err
		}
		for _, rule := range attemptRules(route) {
			subject := attemptSubject(route, rule.kind, client, username)
			if _, err = tx.Exec(ctx, `INSERT INTO identity_login_failures(route,kind,subject,window_start,failures) VALUES($1,$2,$3,$4,0) ON CONFLICT(route,kind,subject) DO NOTHING`, route, rule.kind, subject, now); err != nil {
				return err
			}
			var start time.Time
			var failures int
			if err = tx.QueryRow(ctx, `SELECT window_start,failures FROM identity_login_failures WHERE route=$1 AND kind=$2 AND subject=$3 FOR UPDATE`, route, rule.kind, subject).Scan(&start, &failures); err != nil {
				return err
			}
			if !now.Before(start.Add(failureWindow)) || start.After(now) {
				start, failures = now, 0
			}
			failures++
			if failures >= rule.limit {
				_, err = tx.Exec(ctx, `UPDATE identity_login_failures SET window_start=$1,failures=0,locked_until=$2 WHERE route=$3 AND kind=$4 AND subject=$5`, now, now.Add(rule.lock), route, rule.kind, subject)
			} else {
				_, err = tx.Exec(ctx, `UPDATE identity_login_failures SET window_start=$1,failures=$2 WHERE route=$3 AND kind=$4 AND subject=$5`, start, failures, route, rule.kind, subject)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	return dbError(ctx, err)
}

func (s *Store) ClearFailures(ctx context.Context, route string, client netip.Addr, username string) error {
	if err := s.valid(ctx); err != nil {
		return err
	}
	if !validAttempt(route, client, username) {
		return ErrInvalid
	}
	for _, rule := range attemptRules(route) {
		if _, err := s.pool.Exec(ctx, `DELETE FROM identity_login_failures WHERE route=$1 AND kind=$2 AND subject=$3`, route, rule.kind, attemptSubject(route, rule.kind, client, username)); err != nil {
			return dbError(ctx, err)
		}
	}
	return nil
}
