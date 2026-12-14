package postgres

import (
	"apadana.local/apadana/internal/domain/wgpolicy"
	"context"
	"errors"
	"github.com/jackc/pgx/v5/pgxpool"
	"testing"
)

func TestWGEpochClosureInputBeforeDatabase(t *testing.T) {
	s, _ := NewWireGuardStore(new(pgxpool.Pool))
	if _, e := s.CloseNativeEpochTx(context.Background(), forbiddenSecretTx{}, testNode, "", "", 0, 0, false); !errors.Is(e, ErrWGInvalid) {
		t.Fatal("invalid closure reached SQL")
	}
	if e := s.VerifyNativeEpochClosureTx(context.Background(), forbiddenSecretTx{}, testNode, "", ""); !errors.Is(e, ErrWGInvalid) {
		t.Fatal("invalid proof reached SQL")
	}
}
func TestWGEpochClosureResumeInputBeforeDatabase(t *testing.T) {
	s, _ := NewWireGuardStore(new(pgxpool.Pool))
	if _, e := s.ResumeEpochPolicyTx(context.Background(), forbiddenSecretTx{}, WGProvision{}, 0, 0, wgpolicy.Snapshot{}); !errors.Is(e, ErrWGInvalid) {
		t.Fatal("invalid epoch resume reached SQL")
	}
}
