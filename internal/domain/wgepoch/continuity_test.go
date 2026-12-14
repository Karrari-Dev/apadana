package wgepoch

import (
	"testing"

	"apadana.local/apadana/internal/domain/wgpolicy"
)

func TestNativeEpochKnownContinuity(t *testing.T) {
	for _, mode := range []string{"unlimited", "finite", "first-unknown", "unknown-policy", "version-zero", "version-future", "same-boot", "missing-counter"} {
		t.Run(mode, func(t *testing.T) {
			e := lossFixture(t)
			version := KnownContinuityVersion
			switch mode {
			case "finite", "first-unknown":
				p, err := wgpolicy.Decode(e.Resource.Policy.CanonicalPolicy)
				if err != nil {
					t.Fatal("synthetic retained policy", err)
				}
				s := p.Spec()
				if mode == "finite" {
					limit := int64(100)
					s.VolumeBytes = &limit
				} else {
					s.ExpiryMode = "first_connection"
					s.FirstObservedDays = 2
				}
				p, err = wgpolicy.New(s)
				if err != nil {
					t.Fatal("synthetic retained policy", err)
				}
				e.Resource.Policy.CanonicalPolicy = p.Canonical()
			case "unknown-policy":
				e.Resource.Policy = nil
				e.Resource.MeterEpoch = ""
			case "version-zero":
				version = 0
			case "version-future":
				version++
			case "same-boot":
				e.CurrentBootID = e.OldEpoch.BootID
			case "missing-counter":
				e.Resource.Counter = nil
			}
			allowed := mode == "unlimited" || mode == "finite" || mode == "first-unknown"
			if (e.ContinuityBlockReason(version) == "") != allowed {
				t.Fatal("continuity classification ignored evidence/version boundary")
			}
			if e.Tail != "unknown" || e.Resource.FirstObservedUnix != 0 || e.Resource.KnownUploadBytes != 10 || e.Resource.KnownDownloadBytes != 20 {
				t.Fatal("classification changed retained facts")
			}
		})
	}
}
