//go:build linux

package install

import "context"

func recordPGIdentity(ctx context.Context, s *installState) error {
	raw, e := runTool(ctx, toolPGControl, []string{postgresData}, nil, s.own.PostgresUID, s.own.PostgresGID)
	defer clear(raw)
	if e != nil {
		return e
	}
	id, e := controlSystemID(raw)
	if e != nil {
		return e
	}
	if s.own.PostgresSystemID != "" {
		if id != s.own.PostgresSystemID {
			return ErrDrift
		}
		return nil
	}
	s.own.PostgresSystemID = id
	return s.save()
}
