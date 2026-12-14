package install

import (
	"context"
	"errors"
	"testing"
)

func TestInstallCoordinatorContextAndPlatformFailBeforeEffects(t *testing.T) {
	if _, e := Apply(nil, Request{}); !errors.Is(e, ErrInvalid) {
		t.Fatal("nil context accepted", e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := Apply(ctx, Request{}); !errors.Is(e, context.Canceled) {
		t.Fatal("cancelled operation began effects", e)
	}
}

func TestInstallStepIntentCannotAdvanceUnknownOrCompletedState(t *testing.T) {
	for _, kind := range []string{"unknown", "changed", "completed"} {
		t.Run(kind, func(t *testing.T) {
			o := ownership{Steps: []step{{"files", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "planned"}}}
			name, intent := "files", o.Steps[0].Intent
			if kind == "unknown" {
				name = "shell"
			}
			if kind == "changed" {
				intent = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
			}
			if kind == "completed" {
				o.Steps[0].State = "complete"
			}
			changed, e := stepIntent(&o, name, intent)
			if kind == "completed" {
				if e != nil || changed {
					t.Fatal("completed step was rewritten", e)
				}
			} else if e == nil {
				t.Fatal("unknown/changed intent accepted")
			}
		})
	}
}

func TestInstallStepCompletionRequiresMatchingPlannedIntent(t *testing.T) {
	o := ownership{}
	intent := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, e := stepComplete(&o, "network", intent); e == nil {
		t.Fatal("unplanned effect reported complete")
	}
	if _, e := stepIntent(&o, "network", intent); e != nil {
		t.Fatal(e)
	}
	if changed, e := stepComplete(&o, "network", intent); e != nil || !changed {
		t.Fatal("matching observed effect rejected", e)
	}
	if changed, e := stepComplete(&o, "network", intent); e != nil || changed {
		t.Fatal("exact receipt retry changed revision", e)
	}
}
