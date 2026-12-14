package wgipc

import (
	"context"
	"errors"
	"log"
	"time"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/domain/command"
)

func (s *Server) RunSampler(ctx context.Context, interfaceIDs []string) error {
	if s == nil || s.authority == nil || s.executor == nil || ctx == nil || len(interfaceIDs) == 0 || len(interfaceIDs) > 64 {
		return wireguardexec.ErrInvalid
	}
	ids := append([]string(nil), interfaceIDs...)
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !command.ValidID(id) || seen[id] {
			return wireguardexec.ErrInvalid
		}
		seen[id] = true
	}
	caller, err := s.authority.SamplerCaller(ctx)
	if err != nil {
		return err
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	last := map[string]string{}
	for {
		for _, id := range ids {
			_, err := s.executor.SampleCounters(ctx, caller, id)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			text := ""
			if err != nil {
				text = err.Error()
			}
			if text != last[id] {
				if text != "" {
					log.Printf("wireguard sampler interface=%s failed: %v", id, err)
				} else {
					log.Printf("wireguard sampler interface=%s recovered", id)
				}
				last[id] = text
			}
			if err != nil && !errors.Is(err, wireguardexec.ErrBusy) {
				continue
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
