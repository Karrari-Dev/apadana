package httpapi

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestL2TPPasswordStartingWithAtIsRefusedAtInput(t *testing.T) {
	for _, body := range []string{`{"l2tp_password":"@/etc/shadow"}`, `{"l2tp_password":" @abcd"}`} {
		if _, err := wgHTTPParsePatch(t, body); !errors.Is(err, errL2TPAt) {
			t.Fatalf("%s was not refused with the @ error: %v", body, err)
		}
	}
	patch, err := wgHTTPParsePatch(t, `{"l2tp_password":"ab@cd"}`)
	if err != nil || string(patch.L2TPPassword) != "ab@cd" {
		t.Fatalf("an inner @ was refused: %v", err)
	}
	template, _ := json.Marshal(map[string]any{"l2tp_ipsec_enabled": true, "l2tp_password": "@abcd"})
	if _, _, err := bulkCreateInput(bulkCreateBody{Usernames: []string{"bulk_one"}, Template: template}); !errors.Is(err, errL2TPAt) {
		t.Fatalf("bulk template with @ was not refused: %v", err)
	}
}
