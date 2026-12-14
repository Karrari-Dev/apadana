package install

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func signedBody(t *testing.T, body []byte, seed [32]byte) []byte {
	t.Helper()
	key := ed25519.NewKeyFromSeed(seed[:])
	sig := ed25519.Sign(key, append([]byte(receiptDomain), body...))
	raw, err := json.Marshal(signedOwnership{base64.StdEncoding.EncodeToString(body), base64.StdEncoding.EncodeToString(sig)})
	if err != nil {
		t.Fatal("signed fixture")
	}
	return raw
}

func TestReceiptWithAnUpgradeOrRepairRecordIsRefused(t *testing.T) {
	o, seed := maintainedOwnershipFixture(t)
	defer clear(seed[:])
	body := mustJSON(o)
	for _, field := range []string{`"existing_upgrade":{"version":1,"state":"complete"}`, `"initial_accounts_repair":{"schema_version":1}`} {
		legacy := bytes.Replace(body, []byte(`"files":`), []byte(field+`,"files":`), 1)
		if bytes.Equal(legacy, body) {
			t.Fatal("fixture did not carry the field")
		}
		if _, err := readOwnership(signedBody(t, legacy, seed), seed); err == nil {
			t.Fatalf("receipt with %s accepted", field)
		}
	}
}

func TestReceiptFromAFreshInstallReadsBackControl(t *testing.T) {
	o, seed := maintainedOwnershipFixture(t)
	defer clear(seed[:])
	got, err := readOwnership(signedBody(t, mustJSON(o), seed), seed)
	if err != nil || !bytes.Equal(mustJSON(got), mustJSON(o)) {
		t.Fatalf("fresh receipt refused: %v", err)
	}
}
