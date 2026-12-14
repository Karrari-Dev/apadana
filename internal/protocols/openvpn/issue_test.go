package openvpn

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/command"
)

func sampleMaterial() Material {
	return Material{
		KeyID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", NodeID: "22222222-2222-4222-8222-222222222222",
		ResourceID: "33333333-3333-4333-8333-333333333333", Generation: 1, CredentialRevision: 2,
		CertificateID: certificateID, PasswordID: passwordID, CertificateVersion: 1, PasswordVersion: 4,
		Now: time.Date(2026, 11, 13, 0, 0, 0, 0, time.UTC),
	}
}

func TestIssueSealsBothSecrets(t *testing.T) {
	var key [32]byte
	key[0] = 9
	issued, err := Issue(key, sampleMaterial(), rand.Reader)
	if err != nil {
		t.Fatal("dual credential was not issued")
	}
	body, err := json.Marshal(map[string]any{
		"kind":            ClientKind,
		"certificate_ref": map[string]any{"id": issued.Client.CertificateRef.ID, "version": issued.Client.CertificateRef.Version},
		"password_ref":    map[string]any{"id": issued.Client.PasswordRef.ID, "version": issued.Client.PasswordRef.Version},
	})
	if err != nil {
		t.Fatal("fixture")
	}
	decoded, err := DecodeClientCommand(command.Command{
		ID: "11111111-1111-4111-8111-111111111111", NodeID: sampleMaterial().NodeID, ResourceID: sampleMaterial().ResourceID,
		Generation: 1, Revision: 2, Operation: "ensure", Payload: body,
	})
	if err != nil || decoded.Client != issued.Client {
		t.Fatal("issued references were not a valid client command")
	}
	cert, err := OpenCertificate(key, sampleMaterial(), issued.Certificate)
	if err != nil || cert.Client.CheckSignatureFrom(cert.CA) != nil || !cert.Key.PublicKey.Equal(cert.Client.PublicKey) {
		t.Fatal("sealed certificate did not open")
	}
	clientUse := false
	for _, use := range cert.Client.ExtKeyUsage {
		clientUse = clientUse || use == x509.ExtKeyUsageClientAuth
	}
	if !clientUse || cert.Client.IsCA {
		t.Fatal("client certificate can sign or cannot authenticate")
	}
	password, err := OpenPassword(key, sampleMaterial(), issued.Password)
	if err != nil || len(password) != passwordLength {
		t.Fatal("sealed password did not open")
	}
	defer clear(password)
	if bytes.Contains(body, password) || bytes.Contains(issued.Certificate.Ciphertext, password) || bytes.Contains(issued.Password.Ciphertext, password) || bytes.Contains(issued.Certificate.Ciphertext, []byte("PRIVATE")) {
		t.Fatal("plaintext secret stored beside the seal")
	}
	if strings.Contains(fmt.Sprint(issued), string(password)) || strings.Contains(fmt.Sprint(cert), string(password)) || fmt.Sprint(issued) != redacted {
		t.Fatal("issued value exposed the password")
	}
	if _, err = OpenPassword(key, sampleMaterial(), issued.Certificate); err == nil {
		t.Fatal("certificate seal opened as a password")
	}
	wrong := sampleMaterial()
	wrong.ResourceID = "44444444-4444-4444-8444-444444444444"
	if _, err = OpenCertificate(key, wrong, issued.Certificate); err == nil {
		t.Fatal("certificate opened for another client")
	}
	var other [32]byte
	other[0] = 8
	if _, err = OpenPassword(other, sampleMaterial(), issued.Password); err == nil {
		t.Fatal("password opened with the wrong key")
	}
}

func TestTypedPasswordAllowsFourCharacters(t *testing.T) {
	if !passwordAccepted([]byte("abcd")) || passwordAccepted([]byte("abc")) || !passwordAccepted([]byte("1234")) || !passwordAccepted([]byte("user_01")) || !passwordAccepted([]byte("My Pass 123")) || !passwordAccepted(bytes.Repeat([]byte("a"), typedPasswordMax)) || passwordAccepted(bytes.Repeat([]byte("a"), typedPasswordMax+1)) || passwordAccepted([]byte("12\n4")) {
		t.Fatal("typed password length changed")
	}
}

func TestIssueRejectsSharedSecret(t *testing.T) {
	m := sampleMaterial()
	m.PasswordID = m.CertificateID
	var key [32]byte
	key[0] = 9
	issued, err := Issue(key, m, rand.Reader)
	if err == nil || len(issued.Password.Ciphertext) != 0 {
		t.Fatal("one stored secret satisfied both factors")
	}
	if _, err = Issue([32]byte{}, sampleMaterial(), rand.Reader); err == nil {
		t.Fatal("an empty key sealed a client")
	}
}
