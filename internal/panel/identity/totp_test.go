package identity

import (
	"testing"
	"time"
)

func TestTOTPMatchesTheStandardVector(t *testing.T) {
	secret := []byte("12345678901234567890")
	if totpCode(secret, 1) != "287082" {
		t.Fatal("totp")
	}
	step, ok := totpMatches(secret, "287082", time.Unix(59, 0), 0)
	if !ok || step != 1 {
		t.Fatal("window")
	}
	if _, ok = totpMatches(secret, "287082", time.Unix(59, 0), 1); ok {
		t.Fatal("replay")
	}
	codes, hashes, err := backupCodes()
	if err != nil || len(codes) != 8 || hashes == "" {
		t.Fatal("backup")
	}
	next, ok := takeBackup(hashes, codes[0])
	if !ok || next == hashes {
		t.Fatal("consume")
	}
	if _, ok = takeBackup(next, codes[0]); ok {
		t.Fatal("reuse")
	}
}
