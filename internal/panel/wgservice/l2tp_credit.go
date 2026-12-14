package wgservice

import (
	"context"
	"math"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/postgres"
)

type L2TPSample struct {
	Name     string
	Upload   int64
	Download int64
	Sequence int64
}

func l2tpAccountingSequence(fileSeq int64) (int64, bool) {
	if fileSeq < 1 || fileSeq >= math.MaxInt64 {
		return 0, false
	}
	return fileSeq + 1, true
}

func (s *Service) CreditL2TP(ctx context.Context, nodeID string, samples []L2TPSample) error {
	if s == nil || s.pool == nil || s.accounting == nil || ctx == nil || !command.ValidID(nodeID) || len(samples) > 1<<16 {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(samples) == 0 {
		return nil
	}
	names := make([]string, 0, len(samples))
	seen := make(map[string]L2TPSample, len(samples))
	for _, sample := range samples {
		if !command.ValidLoginName(sample.Name) || sample.Upload < 0 || sample.Download < 0 || sample.Sequence < 1 {
			return ErrInvalid
		}
		if _, ok := seen[sample.Name]; ok {
			return ErrInvalid
		}
		seen[sample.Name] = sample
		names = append(names, sample.Name)
	}
	rows, err := s.pool.Query(ctx, `SELECT username, resource_id::text FROM user_accounts WHERE NOT deleted AND active AND policy->>'l2tp_enabled' = 'true' AND username = ANY($1::text[])`, names)
	if err != nil {
		return ErrStorage
	}
	defer rows.Close()
	byName := make(map[string]string, len(names))
	for rows.Next() {
		var name, resource string
		if err = rows.Scan(&name, &resource); err != nil {
			return ErrStorage
		}
		if command.ValidLoginName(name) && command.ValidID(resource) {
			byName[name] = resource
		}
	}
	if err = rows.Err(); err != nil {
		return ErrStorage
	}
	regs := make([]postgres.CounterRegistration, 0, len(byName))
	batch := make([]accounting.Sample, 0, len(byName))
	for name, resource := range byName {
		sample := seen[name]
		seq, ok := l2tpAccountingSequence(sample.Sequence)
		if !ok {
			continue
		}
		regs = append(regs, postgres.CounterRegistration{
			Binding:  postgres.CounterBinding{Lifetime: resource, NodeID: nodeID, UserID: resource, Protocol: "l2tp"},
			Baseline: accounting.Sample{Lifetime: resource, Sequence: 1},
		})
		batch = append(batch, accounting.Sample{Lifetime: resource, Sequence: seq, UploadBytes: sample.Upload, DownloadBytes: sample.Download})
	}
	if len(batch) == 0 {
		return nil
	}
	for start := 0; start < len(batch); start += creditChunk {
		end := min(start+creditChunk, len(batch))
		if _, err = s.accounting.RegisterLifetimeBatch(ctx, regs[start:end]); err != nil {
			return ErrStorage
		}
		if _, err = s.accounting.IngestBatch(ctx, nodeID, batch[start:end]); err != nil {
			return ErrStorage
		}
	}
	return nil
}

const creditChunk = 256
