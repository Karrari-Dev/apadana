package install

import (
	"strings"
	"testing"
)

func TestInstallUbuntuReleaseFloor(t *testing.T) {
	for _, version := range []string{"22.04", "22.10", "24.04", "26.04", "30.10"} {
		if !supportedUbuntu("ubuntu", version) {
			t.Fatal("supported Ubuntu rejected", version)
		}
	}
	for _, version := range []string{"20.04", "22.03", "22.00", "24.13", "24.04.1", "24.4", "x.04", "22.+4"} {
		if supportedUbuntu("ubuntu", version) {
			t.Fatal("invalid release accepted", version)
		}
	}
	if supportedUbuntu("debian", "24.04") || supportedRelease("debian", "11") || supportedRelease("debian", "24.04") {
		t.Fatal("foreign distro accepted")
	}
	if !supportedRelease("ubuntu", "24.04") || !supportedRelease("debian", "12") || !supportedRelease("debian", "13") {
		t.Fatal("supported release rejected")
	}
	if !supportedArch("x86_64") || !supportedArch("aarch64") || supportedArch("i686") {
		t.Fatal("arch check drifted")
	}
}

func TestInstallPostgresMajorAndOwnedUnit(t *testing.T) {
	for _, major := range []int{14, 16, 17, 18} {
		unit := renderUnits(major)["apadana-postgresql.service"]
		got, err := postgresUnitMajor(unit)
		if err != nil || got != major || !strings.Contains(unit, "ExecStart="+postgresBin(major, "postgres")) {
			t.Fatal("major not preserved", major, err)
		}
	}
	for _, value := range []string{"13", "014", "16/bin/foreign", "16.1", "100", "-14"} {
		if _, err := postgresMajor(value); err == nil {
			t.Fatal("unsafe major accepted", value)
		}
	}
	if renderUnits(-1) != nil {
		t.Fatal("unsafe service major accepted")
	}
	legacy := renderUnits()["apadana-postgresql.service"]
	if major, err := postgresUnitMajor(legacy); err != nil || major != 16 {
		t.Fatal("legacy PG16 changed")
	}
	for _, unit := range []string{strings.ReplaceAll(legacy, "bin/postgres", "bin/foreign"), strings.ReplaceAll(legacy, postgresData, "/foreign")} {
		if _, err := postgresUnitMajor(unit); err == nil {
			t.Fatal("foreign unit accepted")
		}
	}
}
