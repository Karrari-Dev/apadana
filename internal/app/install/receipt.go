package install

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"apadana.local/apadana/internal/domain/command"
)

const receiptDomain = "apadana.install.ownership.v1\x00"

type ownedFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}
type step struct {
	Name   string `json:"name"`
	Intent string `json:"intent"`
	State  string `json:"state"`
}
type ownedDirectory struct {
	Path           string `json:"path"`
	Device, Inode  uint64
	Mode, UID, GID uint32
}
type ownership struct {
	Schema           int               `json:"schema"`
	Revision         int64             `json:"revision"`
	OperationID      string            `json:"operation_id"`
	RequestSHA256    string            `json:"request_sha256"`
	NodeID           string            `json:"node_id"`
	InterfaceID      string            `json:"interface_id"`
	NamespaceID      string            `json:"namespace_id"`
	APIUID           uint32            `json:"api_uid"`
	APIGID           uint32            `json:"api_gid"`
	PostgresUID      uint32            `json:"postgres_uid"`
	PostgresGID      uint32            `json:"postgres_gid"`
	PostgresSystemID string            `json:"postgres_system_id,omitempty"`
	WGPublicKey      string            `json:"wg_public_key"`
	Release          releaseInput      `json:"release"`
	Files            []ownedFile       `json:"files"`
	Steps            []step            `json:"steps"`
	Directories      []ownedDirectory  `json:"directories,omitempty"`
	ReleaseRefreshes []releaseRefresh  `json:"release_refreshes,omitempty"`
	UnitPublications []unitPublication `json:"unit_publications,omitempty"`
}
type signedOwnership struct {
	Body      string `json:"body"`
	Signature string `json:"signature"`
}

func (ownership) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "install.Ownership[redacted]") }
func (signedOwnership) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "install.SignedOwnership[redacted]")
}
func hexBytes(b []byte) string { return hex.EncodeToString(b) }
func randomID() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", ErrStorage
	}
	defer clear(b[:])
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	var out [36]byte
	hex.Encode(out[:8], b[:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:], b[10:])
	return string(out[:]), nil
}
func validOwnership(o ownership) bool {
	if o.Schema != 1 || o.Revision < 1 || !command.ValidID(o.OperationID) || !hexLower(o.RequestSHA256, 64) || !command.ValidID(o.NodeID) || !command.ValidID(o.InterfaceID) || !command.ValidID(o.NamespaceID) || o.APIUID == 0 || o.APIGID == 0 || o.PostgresUID == 0 || o.PostgresGID == 0 || o.APIUID == o.PostgresUID || o.APIGID == o.PostgresGID || len(o.Files) > 64 || len(o.Steps) > 64 || len(o.Directories) > 24 {
		return false
	}
	if o.PostgresSystemID != "" && !validSystemID(o.PostgresSystemID) {
		return false
	}
	if _, e := parseRecordedRelease(mustJSON(o.Release)); e != nil {
		return false
	}
	if _, ok := releaseRefreshBase(o); !ok {
		return false
	}
	key, e := base64.StdEncoding.Strict().DecodeString(o.WGPublicKey)
	if e != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != o.WGPublicKey || bytes.Equal(key, make([]byte, 32)) {
		return false
	}
	last := ""
	for _, f := range o.Files {
		if !ownedPath(f.Path) || f.Path <= last || !hexLower(f.SHA256, 64) || f.Mode&^0777 != 0 || f.Mode&022 != 0 {
			return false
		}
		last = f.Path
	}
	seen := map[string]bool{}
	for _, d := range o.Directories {
		if !installDirectoryPath(d.Path) || seen[d.Path] || d.Inode == 0 || d.Mode&^0777 != 0 || d.Mode&022 != 0 {
			return false
		}
		seen[d.Path] = true
	}
	for _, s := range o.Steps {
		if !stepName(s.Name) || seen[s.Name] || !hexLower(s.Intent, 64) || (s.State != "planned" && s.State != "complete") {
			return false
		}
		seen[s.Name] = true
	}
	return true
}
func ownedPath(p string) bool {
	if !validPath(p) {
		return false
	}
	switch p {
	case stateDirectory + "/material.json", stateDirectory + "/admin-bootstrap.json":
		return true
	case "/opt/apadana/bin/apadana-panel", "/etc/systemd/system/apadana-postgresql.service", "/etc/systemd/system/apadana-network.service", "/etc/systemd/system/apadana-local-node.service", "/etc/systemd/system/apadana-local-node.socket", "/etc/systemd/system/apadana-panel.service":
		return true
	}
	return len(p) > len("/etc/apadana/") && p[:len("/etc/apadana/")] == "/etc/apadana/"
}
func stepName(s string) bool {
	switch s {
	case "accounts", "directories", "files", "postgres-init", "postgres-start", "database", "network", "units", "ready":
		return true
	}
	return false
}

const maxOwnershipBytes = 32<<10 + maxReleaseRefreshes<<11

const maxOwnershipFileBytes = maxOwnershipBytes + maxOwnershipBytes/3 + 16<<10

const ownershipDecodeBudget = 48 << 10

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
func signOwnership(o ownership, seed [32]byte) ([]byte, error) {
	if !validOwnership(o) || seed == ([32]byte{}) {
		return nil, ErrInvalid
	}
	b, e := json.Marshal(o)
	if e != nil || len(b) > maxOwnershipBytes {
		return nil, ErrStorage
	}
	key := ed25519.NewKeyFromSeed(seed[:])
	defer clear(key)
	msg := append([]byte(receiptDomain), b...)
	defer clear(msg)
	sig := ed25519.Sign(key, msg)
	raw, e := json.Marshal(signedOwnership{base64.StdEncoding.EncodeToString(b), base64.StdEncoding.EncodeToString(sig)})
	if e != nil || len(raw) > maxOwnershipFileBytes {
		clear(raw)
		return nil, ErrStorage
	}
	return raw, nil
}
func readOwnership(raw []byte, seed [32]byte) (ownership, error) {
	var out ownership
	var signed signedOwnership
	if seed == ([32]byte{}) || !requiredObject(raw, "body", "signature") || decodeStrict(raw, maxOwnershipFileBytes, &signed) != nil {
		return out, ErrDrift
	}
	body, e := base64.StdEncoding.Strict().DecodeString(signed.Body)
	if e != nil || len(body) > maxOwnershipBytes || base64.StdEncoding.EncodeToString(body) != signed.Body {
		return out, ErrDrift
	}
	sig, e := base64.StdEncoding.Strict().DecodeString(signed.Signature)
	if e != nil || len(sig) != 64 || base64.StdEncoding.EncodeToString(sig) != signed.Signature {
		return out, ErrDrift
	}
	key := ed25519.NewKeyFromSeed(seed[:])
	defer clear(key)
	msg := append([]byte(receiptDomain), body...)
	defer clear(msg)
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), msg, sig) || decodeStrictBudget(body, maxOwnershipBytes, ownershipDecodeBudget, &out) != nil || !validOwnership(out) {
		return ownership{}, ErrDrift
	}
	canonical, e := json.Marshal(out)
	if e != nil || !bytes.Equal(body, canonical) {
		return ownership{}, ErrDrift
	}
	return out, nil
}
func addOwnedFile(o *ownership, path string, data []byte, mode, uid, gid uint32) error {
	if o == nil || !ownedPath(path) || mode&^0777 != 0 || mode&022 != 0 || uid == ^uint32(0) || gid == ^uint32(0) {
		return ErrInvalid
	}
	h := sha256.Sum256(data)
	f := ownedFile{path, hexBytes(h[:]), mode, uid, gid}
	for _, existing := range o.Files {
		if existing.Path == path {
			if existing == f {
				return nil
			}
			return ErrDrift
		}
	}
	if len(o.Files) >= 64 {
		return ErrInvalid
	}
	o.Files = append(o.Files, f)
	sort.Slice(o.Files, func(i, j int) bool { return o.Files[i].Path < o.Files[j].Path })
	return nil
}
