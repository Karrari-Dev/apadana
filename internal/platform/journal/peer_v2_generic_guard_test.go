package journal

import (
	"context"
	"errors"
	"testing"
)

func TestPeerV2InitialGenericAPICannotCreateReceipt(t *testing.T) {

	_, d, _ := policyTargetsFixture(t)
	for _, api := range []string{"reserve", "complete"} {
		t.Run(api, func(t *testing.T) {
			s := openTest(t, privateTempDir(t))
			ctx := context.Background()
			var e error
			if api == "reserve" {
				_, e = s.Reserve(ctx, d.Envelope)
			} else {
				_, e = s.Complete(ctx, d.Envelope)
			}
			if !errors.Is(e, ErrPeerAPIRequired) {
				t.Fatal("unowned initial V2 bypassed the peer/policy API")
			}
			for _, table := range []string{"inbox", "resource_highwater", "peer_bindings", "peer_command_bindings", "counter_spool", "counter_command_bindings", "wireguard_policy_commands"} {
				var count int
				if s.db.QueryRow(`SELECT count(*) FROM `+table).Scan(&count) != nil || count != 0 {
					t.Fatal("generic V2 rejection persisted a receipt or ownership")
				}
			}
		})
	}
}
