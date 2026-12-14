package wgservice

import (
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"apadana.local/apadana/internal/protocols/l2tp"
)

func TestL2TPExportKeepsThePasswordOutOfTheFile(t *testing.T) {
	const secret = "abcdefghijabcdefghij"
	const resource = "11111111-1111-4111-8111-111111111111"
	file, server, psk, err := l2tpClient("192.0.2.10", "panel-user", []byte(secret))
	if err != nil || server != "192.0.2.10" || psk != "" {
		t.Fatal(err)
	}
	if strings.Contains(file, secret) || strings.Contains(file, "\nport ") || !strings.Contains(file, "username panel-user\n") {
		t.Fatal("client file")
	}
	result := L2TPExport{Username: "panel-user", Server: server, Password: secret, IpsecPSK: psk, Config: file}
	if strings.Contains(fmt.Sprint(result), secret) || strings.Contains(fmt.Sprintf("%#v", result), secret) {
		t.Fatal("export formatting revealed the stored login")
	}
	if _, _, _, err = l2tpClient("192.0.2.10:1701", resource, []byte(secret)); err == nil {
		t.Fatal("a port inside the host was accepted")
	}
	if _, _, _, err = l2tpClient("192.0.2.10", "bad name", []byte(secret)); err == nil {
		t.Fatal("a login outside the username grammar was accepted")
	}
	file, _, _, err = l2tpClient("192.0.2.10", "shayan1", []byte("shay"))
	if err != nil || !strings.Contains(file, "username shayan1\n") {
		t.Fatal("a short password inside the username was rejected")
	}
	if _, _, _, err = l2tpClient("192.0.2.10", "shayan1", []byte("server")); err != nil {
		t.Fatal("the server label was treated as the password")
	}
}

func TestFourCharacterL2TPPasswordOpens(t *testing.T) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal("fixture")
	}
	material := l2tp.Material{
		KeyID: "11111111-1111-4111-8111-111111111111", NodeID: "22222222-2222-4222-8222-222222222222",
		ResourceID: "33333333-3333-4333-8333-333333333333", PasswordID: "44444444-4444-4444-8444-444444444444",
		Generation: 1, CredentialRevision: 1, PasswordVersion: 1, Now: 1_700_000_123,
	}
	sealed, err := l2tp.SealPassword(key, material, []byte("abcd"), rand.Reader)
	if err != nil || len(sealed.Ciphertext) != 20 {
		t.Fatal("a four character password was not sealed")
	}
	service := &Service{openVPNKeyID: material.KeyID, openVPNKey: key}
	opened, err := service.openL2TPPassword(material.NodeID, material.ResourceID, material.PasswordID, material.KeyID, material.Generation, material.CredentialRevision, material.PasswordVersion, material.Now, sealed.Nonce[:], sealed.Ciphertext)
	if err != nil || string(opened) != "abcd" {
		clear(opened)
		t.Fatal("a four character password did not open")
	}
	clear(opened)
}

func TestAppliedL2TPSecretComesFromItsOwnField(t *testing.T) {
	got, err := appliedL2TPSecret("applied-key")
	if err != nil || got != "applied-key" {
		t.Fatal("the applied secret was rejected")
	}
	if _, err = appliedL2TPSecret(" \t"); err != ErrNotReady {
		t.Fatal("an empty secret was exported")
	}
}
