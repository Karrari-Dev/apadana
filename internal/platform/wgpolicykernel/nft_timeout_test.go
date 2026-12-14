package wgpolicykernel

import (
	"net/netip"
	"testing"
)

func TestKernelAdmissionTimeoutPreservesShortAndNegativeInputs(t *testing.T) {
	d := &Driver{names: names{Table: "apd_timeout_fixture"}}
	address := netip.MustParseAddr("10.77.0.2")
	for _, ttl := range []struct {
		ms   int64
		want string
	}{
		{1, "1ms"},
		{3000, "3000ms"},
		{86397000, "86397000ms"},
		{99999999, "99999999ms"},
	} {
		want := "add element inet apd_timeout_fixture admitted { 10.77.0.2 timeout " + ttl.want + " }\n"
		if got := string(d.admissionInput(address, false, ttl.ms)); got != want {
			t.Fatalf("short timeout %d changed: %q", ttl.ms, got)
		}
	}
	if got := string(d.admissionInput(address, false, -1)); got != "add element inet apd_timeout_fixture admitted { 10.77.0.2 }\n" {
		t.Fatalf("unlimited admission changed: %q", got)
	}
	if got := d.admissionInput(address, false, 0); len(got) != 0 {
		t.Fatal("negative closure added an admission")
	}
	if got := string(d.admissionInput(address, true, 0)); got != "delete element inet apd_timeout_fixture admitted { 10.77.0.2 }\n" {
		t.Fatalf("negative closure changed: %q", got)
	}
}

func TestKernelAdmissionTimeoutLongDurationsHaveExactComponents(t *testing.T) {
	d := &Driver{names: names{Table: "apd_timeout_fixture"}}
	address := netip.MustParseAddr("10.77.0.2")

	for _, ttl := range []struct {
		ms   int64
		want string
	}{
		{100000000, "1d3h46m40s"},
		{2591900123, "29d23h58m20s123ms"},
		{2592000000, "30d"},
		{253402300799000, "2932896d23h59m59s"},
	} {
		want := "delete element inet apd_timeout_fixture admitted { 10.77.0.2 }\n" +
			"add element inet apd_timeout_fixture admitted { 10.77.0.2 timeout " + ttl.want + " }\n"
		if got := string(d.admissionInput(address, true, ttl.ms)); got != want {
			t.Fatalf("long timeout %d not exact: %q", ttl.ms, got)
		}
	}
}
