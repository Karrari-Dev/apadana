package localnode

import (
	"context"
	"time"

	"apadana.local/apadana/internal/platform/journal"
)

const (
	journalCompactEvery = time.Hour
	journalCompactKeep  = 24 * time.Hour
	journalCompactBatch = 500
)

func compactJournal(ctx context.Context, j *journal.Store) {
	ticker := time.NewTicker(journalCompactEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		for ctx.Err() == nil {
			n, err := j.Compact(ctx, time.Now().Add(-journalCompactKeep), journalCompactBatch)
			if err != nil || n < journalCompactBatch {
				break
			}
		}
	}
}
