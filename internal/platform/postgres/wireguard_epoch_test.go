package postgres

import (
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"context"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5/pgxpool"
	"strings"
	"testing"
)

func TestWGEpochLossInputBeforeDatabase(t *testing.T) {
	s, _ := NewWireGuardStore(new(pgxpool.Pool))
	for _, tc := range []struct {
		name, node string
		facts      []wgepoch.EpochLoss
	}{
		{"empty", testNode, nil}, {"invalid-node", "", []wgepoch.EpochLoss{{}}},
		{"invalid-evidence", testNode, []wgepoch.EpochLoss{{}}},
		{"oversized", testNode, make([]wgepoch.EpochLoss, wgepoch.MaxLossBatch+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, e := s.RecordNativeEpochLossBatchTx(context.Background(), forbiddenSecretTx{}, tc.node, tc.facts); !errors.Is(e, ErrWGInvalid) {
				t.Fatal("invalid native epoch metadata reached SQL")
			}
		})
	}
}
func TestWGEpochRecoveryInvalidBeforeDatabase(t *testing.T) {
	s, _ := NewWireGuardStore(new(pgxpool.Pool))
	if _, e := s.NativeEpochRecoveryPlanTx(context.Background(), forbiddenSecretTx{}, testNode, [32]byte{}); !errors.Is(e, ErrWGInvalid) {
		t.Fatal("zero event accepted")
	}
	if _, e := s.RecoverNativeEpochTx(context.Background(), forbiddenSecretTx{}, testNode, [32]byte{}, WGNativeEpochRecoveryFence{}, WGProvision{}, wgpolicy.Snapshot{}); !errors.Is(e, ErrWGInvalid) {
		t.Fatal("invalid recovery reached SQL")
	}
}
func TestWGEpochRecoveryMetadataRedacted(t *testing.T) {
	text := fmt.Sprintf("%+v %#v", WGNativeEpochRecoveryPlan{}, WGNativeEpochRecoveryResult{})
	if text == "" || strings.Contains(text, "PSKEnvelope") || strings.Contains(text, "Ciphertext") {
		t.Fatal("missing redacted metadata formatter")
	}
}
