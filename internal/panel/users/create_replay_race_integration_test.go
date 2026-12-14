package users

import (
	"fmt"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestUsersPGExactCreateRetriesAlwaysReplayUnderContention(t *testing.T) {
	s, p, ctx, owner := usersDatabase(t)
	registerUsersLocations(t, s, p, ctx)
	for round := range 150 {
		intent := userIntent()
		intent.OwnerID = owner
		intent.ResourceID = fmt.Sprintf("77777777-7777-4777-8777-%012x", round+1)
		intent.Username = fmt.Sprintf("RaceUser%03d", round)
		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs <- pgx.BeginFunc(ctx, p, func(tx pgx.Tx) error {
					_, err := s.CreateTx(ctx, tx, intent)
					return err
				})
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("round %d: an exact retry of one create request failed with %v", round, err)
			}
		}
	}
}
