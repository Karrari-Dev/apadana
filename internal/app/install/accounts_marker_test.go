package install

import (
	"errors"
	"strings"
	"testing"
)

const accountMarkerTestNode = "11111111-2222-4333-8444-555555555555"

func TestInstallAccountMarkerRoundTripsRealPasswdFields(t *testing.T) {
	marker := ownedAccountComment(accountMarkerTestNode)
	if marker != "APADANA-"+accountMarkerTestNode || strings.ContainsAny(marker, ":\n\r\x00") {
		t.Fatal("owned marker is not a delimiter-safe stable identity")
	}
	rows, err := parseAccounts([]byte("apadana:x:987:987:"+marker+":/nonexistent:/usr/sbin/nologin\n"), false)
	if err != nil || len(rows) != 1 || rows["apadana"].comment != marker || rows["apadana"].id != 987 || rows["apadana"].group != 987 {
		t.Fatal("owned account cannot round-trip real passwd fields")
	}
}

func TestInstallAccountLegacyColonMarkerIsNotAValidPasswdRecord(t *testing.T) {
	_, err := parseAccounts([]byte("apadana:x:987:987:APADANA:"+accountMarkerTestNode+":/nonexistent:/usr/sbin/nologin\n"), false)
	if !errors.Is(err, ErrDependency) {
		t.Fatal("old colon marker unexpectedly became a valid passwd field")
	}
}
