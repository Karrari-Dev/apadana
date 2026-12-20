package wgservice

import (
	"testing"

	"apadana.local/apadana"
)

func TestCapabilitiesVersionMatchesReleaseVersion(t *testing.T) {
	caps := baseCapabilities()
	if caps.Version != apadana.ReleaseVersion() {
		t.Fatalf("baseCapabilities().Version = %q, want %q", caps.Version, apadana.ReleaseVersion())
	}
	if caps.Version == "" {
		t.Fatal("baseCapabilities().Version is empty")
	}
}
