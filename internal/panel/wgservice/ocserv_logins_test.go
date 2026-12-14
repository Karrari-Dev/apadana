package wgservice

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"

	"apadana.local/apadana/internal/protocols/ocserv"
)

func TestStoredAnyConnectPasswordOpensFromItsIssueTime(t *testing.T) {
	if !strings.Contains(ocservLoginSQL, "NOT u.deleted") || !strings.Contains(ocservLoginSQL, "u.active") || !strings.Contains(ocservLoginSQL, "anyconnect_enabled") || !strings.Contains(ocservLoginSQL, "issued_at") || !strings.Contains(ocservLoginSQL, "a.node_id = $1") {
		t.Fatal("the stored password query changed")
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal("fixture")
	}
	material := ocserv.Material{
		KeyID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222",
		ResourceID: "33333333-3333-4333-8333-333333333333", PasswordID: "44444444-4444-4444-8444-444444444444",
		Generation: 1, CredentialRevision: 1, PasswordVersion: 1, Now: 1_700_000_123,
	}
	sealed, err := ocserv.Issue(key, material, rand.Reader)
	if err != nil {
		t.Fatal("password was not sealed")
	}
	service := &Service{openVPNKeyID: material.KeyID, openVPNKey: key}
	plain, err := service.openOcservPassword(material.NodeID, material.ResourceID, material.PasswordID, material.KeyID, material.Generation, material.CredentialRevision, material.PasswordVersion, material.Now, sealed.Nonce[:], sealed.Ciphertext)
	if err != nil || len(plain) != 20 {
		clear(plain)
		t.Fatal("the stored password did not open")
	}
	defer clear(plain)
	wrong, err := service.openOcservPassword(material.NodeID, material.ResourceID, material.PasswordID, material.KeyID, material.Generation, material.CredentialRevision, material.PasswordVersion, material.Now+1, sealed.Nonce[:], sealed.Ciphertext)
	clear(wrong)
	if err == nil || bytes.Contains(sealed.Ciphertext, plain) {
		t.Fatal("another issue time opened the password")
	}
	short, err := ocserv.SealPassword(key, material, []byte("abcd"), rand.Reader)
	if err != nil || len(short.Ciphertext) != 20 {
		t.Fatal("a four character password was not sealed")
	}
	opened, err := service.openOcservPassword(material.NodeID, material.ResourceID, material.PasswordID, material.KeyID, material.Generation, material.CredentialRevision, material.PasswordVersion, material.Now, short.Nonce[:], short.Ciphertext)
	if err != nil || string(opened) != "abcd" {
		clear(opened)
		t.Fatal("a four character password did not open")
	}
	clear(opened)
}
