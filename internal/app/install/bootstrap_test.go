package install

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestInstallPreparedAdminIsStrictAndRedacted(t *testing.T) {
	for _, v := range []bootstrapAdmin{{}, {Username: "admin", PasswordHash: "not-a-hash"}} {
		if v.valid() {
			t.Fatal("invalid prepared administrator accepted")
		}
		if strings.Contains(fmt.Sprintf("%+v %#v", v, v), "not-a-hash") {
			t.Fatal("prepared hash exposed")
		}
	}
}
func TestInstallPreparedAdminCanceledBeforeHash(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := prepareBootstrapAdmin(ctx, adminInput{Username: "admin", Password: "SyntheticPassword24"}); e != context.Canceled {
		t.Fatal("cancellation not preserved")
	}
}
