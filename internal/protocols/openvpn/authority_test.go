package openvpn

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"strings"
	"testing"
	"time"
)

func authorityMaterial(now time.Time) AuthorityMaterial {
	base := sampleMaterial()
	return AuthorityMaterial{KeyID: base.KeyID, NodeID: base.NodeID, AuthorityID: "55555555-5555-4555-8555-555555555555", Generation: 1, Revision: 1, Version: 1, Now: now}
}

func serverMaterial(now time.Time) ServerMaterial {
	base := authorityMaterial(now)
	return ServerMaterial{KeyID: base.KeyID, NodeID: base.NodeID, AuthorityID: base.AuthorityID, ServerID: "66666666-6666-4666-8666-666666666666", Generation: 1, Revision: 1, Version: 1, Now: now}
}

func clientMaterial(now time.Time) Material {
	m := sampleMaterial()
	m.Now = now
	return m
}

func extraClient(now time.Time) Material {
	m := clientMaterial(now)
	m.ResourceID = "44444444-4444-4444-8444-444444444444"
	m.CertificateID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	m.PasswordID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	return m
}

func testKey(t *testing.T) [32]byte {
	t.Helper()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil || zeroBytes(key[:]) {
		t.Fatal("fixture")
	}
	return key
}

func TestSharedAuthoritySignsServerAndClient(t *testing.T) {
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	key := testKey(t)
	am, sm, cm := authorityMaterial(now), serverMaterial(now), clientMaterial(now)
	authority, err := IssueAuthority(key, am, rand.Reader)
	if err != nil {
		t.Fatal("authority was not sealed")
	}
	opened, err := OpenAuthority(key, am, authority)
	if err != nil || !opened.CA.IsCA || !opened.Key.PublicKey.Equal(opened.CA.PublicKey) {
		t.Fatal("authority did not open")
	}
	server, err := IssueServer(key, authority, am, sm, rand.Reader)
	if err != nil {
		t.Fatal("server certificate was not sealed")
	}
	leaf, err := OpenServer(key, sm, server)
	if err != nil || leaf.Cert.CheckSignatureFrom(opened.CA) != nil || !hasUse(leaf.Cert, x509.ExtKeyUsageServerAuth) || hasUse(leaf.Cert, x509.ExtKeyUsageClientAuth) {
		t.Fatal("server certificate did not open")
	}
	issued, err := IssueClient(key, authority, am, cm, rand.Reader)
	if err != nil {
		t.Fatal("client was not sealed")
	}
	cert, err := OpenCertificate(key, cm, issued.Certificate)
	if err != nil || cert.Client.CheckSignatureFrom(opened.CA) != nil || !bytes.Equal(cert.CA.Raw, opened.CA.Raw) || cert.Client.IsCA || !hasUse(cert.Client, x509.ExtKeyUsageClientAuth) {
		t.Fatal("client was not signed by the shared authority")
	}
	password, err := OpenPassword(key, cm, issued.Password)
	if err != nil || len(password) != passwordLength {
		t.Fatal("client password did not open")
	}
	defer clear(password)
	caKey, err := x509.MarshalPKCS8PrivateKey(opened.Key)
	if err != nil {
		t.Fatal("fixture")
	}
	defer clear(caKey)
	if bytes.Contains(issued.Certificate.Ciphertext, caKey) || bytes.Contains(issued.Certificate.Ciphertext, password) || bytes.Contains(server.Ciphertext, password) {
		t.Fatal("plaintext secret stored beside the seal")
	}
	if fmt.Sprint(opened) != redacted || fmt.Sprint(leaf) != redacted || strings.Contains(fmt.Sprintf("%#v", issued), string(password)) {
		t.Fatal("authority formatting exposed a secret")
	}
	if _, err = OpenPassword(key, cm, issued.Certificate); err == nil {
		t.Fatal("certificate seal opened as a password")
	}
	if _, err = OpenServer(key, sm, issued.Certificate); err == nil {
		t.Fatal("client seal opened as the server")
	}
	if _, err = OpenAuthority(key, am, server); err == nil {
		t.Fatal("server seal opened as the authority")
	}
}

func TestSharedAuthorityRejectsTheWrongSeal(t *testing.T) {
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	key := testKey(t)
	am := authorityMaterial(now)
	authority, err := IssueAuthority(key, am, rand.Reader)
	if err != nil {
		t.Fatal("authority was not sealed")
	}
	wrong := am
	wrong.AuthorityID = "77777777-7777-4777-8777-777777777777"
	if _, err = OpenAuthority(key, wrong, authority); err == nil {
		t.Fatal("authority opened for another id")
	}
	var other [32]byte
	other[0] = key[0] ^ 0xff
	if _, err = OpenAuthority(other, am, authority); err == nil {
		t.Fatal("authority opened with the wrong key")
	}
	sm := serverMaterial(now)
	sm.ServerID = sm.AuthorityID
	if _, err = IssueServer(key, authority, am, sm, rand.Reader); err == nil {
		t.Fatal("server used the authority id")
	}
	cm := clientMaterial(now)
	cm.PasswordID = cm.CertificateID
	issued, err := IssueClient(key, authority, am, cm, rand.Reader)
	if err == nil || len(issued.Password.Ciphertext) != 0 {
		t.Fatal("one stored secret satisfied both factors")
	}
	cm = clientMaterial(now)
	cm.ResourceID = am.AuthorityID
	if _, err = IssueClient(key, authority, am, cm, rand.Reader); err == nil {
		t.Fatal("client reused the authority id")
	}
}
