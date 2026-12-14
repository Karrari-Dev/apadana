package panelapi

import (
	"encoding/base64"
	"testing"
)

func TestParseRestoreKeys(t *testing.T) {
	a := base64.StdEncoding.EncodeToString(make([]byte, 32))
	b := base64.StdEncoding.EncodeToString(append(make([]byte, 31), 1))
	got := parseRestoreKeys([]byte(a + "\n" + b + "\n\n"))
	if len(got) != 2 || !got[[32]byte{}] {
		t.Fatal(got)
	}
	if parseRestoreKeys([]byte(a+"\nnot-a-key\n")) != nil {
		t.Fatal("a damaged list was trusted")
	}
	if parseRestoreKeys([]byte("\n")) != nil {
		t.Fatal("an empty list asked for a targeted restore")
	}
}
