package install

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
)

func syntheticOwnership(t *testing.T) (ownership, [32]byte) {
	t.Helper()
	m, seed, e := newMaterial()
	if e != nil {
		t.Fatal("synthetic material unavailable")
	}
	defer m.clear()
	o := ownership{Schema: 1, Revision: 1, OperationID: syntheticRequest().OperationID, RequestSHA256: string(bytes.Repeat([]byte("a"), 64)), NodeID: m.NodeID, InterfaceID: m.InterfaceID, NamespaceID: m.NamespaceID, APIUID: 45671, APIGID: 45671, PostgresUID: 45672, PostgresGID: 45672, WGPublicKey: base64.StdEncoding.EncodeToString(m.WGPublic[:]), Release: releaseInput{SchemaVersion: 1, Version: Version, BuildID: string(bytes.Repeat([]byte("b"), 64)), Commit: string(bytes.Repeat([]byte("c"), 40)), SHA256: string(bytes.Repeat([]byte("d"), 64))}, Steps: []step{{"files", string(bytes.Repeat([]byte("e"), 64)), "planned"}}}
	if e = addOwnedFile(&o, "/etc/apadana/local-node.json", []byte("synthetic"), 0600, 0, 0); e != nil {
		t.Fatal("ownership fixture invalid")
	}
	return o, seed
}
func TestInstallOwnershipSignatureBindsExactFacts(t *testing.T) {
	o, seed := syntheticOwnership(t)
	defer clear(seed[:])
	b, e := signOwnership(o, seed)
	if e != nil {
		t.Fatal("sign failed")
	}
	got, e := readOwnership(b, seed)
	if e != nil || got.NodeID != o.NodeID || got.Files[0] != o.Files[0] {
		t.Fatal("valid signed ownership rejected")
	}
	var signed signedOwnership
	_ = json.Unmarshal(b, &signed)
	raw, _ := base64.StdEncoding.DecodeString(signed.Body)
	raw = bytes.Replace(raw, []byte(`"mode":384`), []byte(`"mode":420`), 1)
	signed.Body = base64.StdEncoding.EncodeToString(raw)
	tampered, _ := json.Marshal(signed)
	if _, e = readOwnership(tampered, seed); !errors.Is(e, ErrDrift) {
		t.Fatal("changed file metadata accepted")
	}
	var other [32]byte
	_, _ = rand.Read(other[:])
	defer clear(other[:])
	if _, e = readOwnership(b, other); !errors.Is(e, ErrDrift) {
		t.Fatal("foreign receipt seed accepted")
	}
}
func TestInstallOwnershipRejectsMalformedHistory(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*ownership)
	}{{"revision-zero", func(o *ownership) { o.Revision = 0 }}, {"root-api", func(o *ownership) { o.APIUID = 0 }}, {"shared-os-identity", func(o *ownership) { o.APIUID = o.PostgresUID }}, {"unknown-file", func(o *ownership) { o.Files[0].Path = "/etc/ssh/sshd_config" }}, {"duplicate-file", func(o *ownership) { o.Files = append(o.Files, o.Files[0]) }}, {"world-writable", func(o *ownership) { o.Files[0].Mode = 0666 }}, {"unknown-step", func(o *ownership) { o.Steps[0].Name = "run-shell" }}, {"unknown-state", func(o *ownership) { o.Steps[0].State = "success" }}, {"duplicate-step", func(o *ownership) { o.Steps = append(o.Steps, o.Steps[0]) }}, {"version-malformed", func(o *ownership) { o.Release.Version = "0.3" }}} {
		t.Run(c.name, func(t *testing.T) {
			o, seed := syntheticOwnership(t)
			defer clear(seed[:])
			c.change(&o)
			if _, e := signOwnership(o, seed); e == nil {
				t.Fatal("invalid ownership signed")
			}
		})
	}
}
func TestInstallOwnedFileSetIsBoundedAndImmutable(t *testing.T) {
	o, seed := syntheticOwnership(t)
	defer clear(seed[:])
	if e := addOwnedFile(&o, o.Files[0].Path, []byte("synthetic"), 0600, 0, 0); e != nil || len(o.Files) != 1 {
		t.Fatal("exact file retry changed ownership")
	}
	if e := addOwnedFile(&o, o.Files[0].Path, []byte("changed"), 0600, 0, 0); !errors.Is(e, ErrDrift) {
		t.Fatal("changed retry adopted")
	}
	if e := addOwnedFile(&o, "/etc/passwd", []byte("unrelated"), 0644, 0, 0); !errors.Is(e, ErrInvalid) {
		t.Fatal("foreign path accepted")
	}
	for i := 0; len(o.Files) < 64; i++ {
		if e := addOwnedFile(&o, "/etc/apadana/f"+strconv.Itoa(i), []byte("synthetic"), 0600, 0, 0); e != nil {
			t.Fatal("bounded fixture insert failed")
		}
	}
	if e := addOwnedFile(&o, "/etc/apadana/local-node.json", []byte("synthetic"), 0600, 0, 0); e != nil {
		t.Fatal("exact retry failed at capacity")
	}
	if e := addOwnedFile(&o, "/etc/apadana/overflow", []byte("synthetic"), 0600, 0, 0); !errors.Is(e, ErrInvalid) {
		t.Fatal("unbounded ownership accepted")
	}
}
func TestInstallMaterialIndependenceAndStableSerialization(t *testing.T) {
	m, seed, e := newMaterial()
	if e != nil {
		t.Fatal("generation failed")
	}
	defer m.clear()
	defer clear(seed[:])
	raw, e := json.Marshal(m)
	if e != nil {
		t.Fatal("serialization failed")
	}
	defer clear(raw)
	restored, e := parseMaterial(raw)
	if e != nil {
		t.Fatal("persisted material rejected")
	}
	defer restored.clear()
	if restored.Schema != 2 || restored.Protocol != m.Protocol || restored.WGPrivate != m.WGPrivate {
		t.Fatal("retry material regenerated")
	}
	if m.Protocol == m.WGPrivate || seed == m.Protocol || seed == m.WGPrivate {
		t.Fatal("independence violated")
	}
	p, e := protocolKeyring(m)
	if e != nil {
		t.Fatal("protocol schema failed")
	}
	defer clear(p)
	m.Protocol = m.WGPrivate
	if validMaterial(m) {
		t.Fatal("key reuse accepted")
	}
}
func TestInstallRequestDigestBindsOwnerFileBytes(t *testing.T) {
	r := syntheticRequest()
	f := []inputFile{{path: r.ReleaseProofFile, hash: sha256.Sum256([]byte("synthetic administrator"))}}
	a, e := planDigest(r, f)
	if e != nil {
		t.Fatal("digest failed")
	}
	f[0].hash = sha256.Sum256([]byte("changed administrator"))
	b, _ := planDigest(r, f)
	if a == b {
		t.Fatal("changed owner bytes share intent")
	}
	r.OperationID = "7f5604f7-c252-4097-bc6b-8e996c136bf1"
	c, _ := planDigest(r, f)
	if b == c {
		t.Fatal("changed operation identity not bound")
	}
}
