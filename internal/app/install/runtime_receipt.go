package install

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
)

const runtimeReceiptDomain = "apadana.install.runtime-directories.v1\x00"

type runtimeOwnership struct {
	Version        int              `json:"version"`
	BootID         string           `json:"boot_id"`
	PreviousBootID string           `json:"previous_boot_id,omitempty"`
	Phase          string           `json:"phase"`
	Directories    []ownedDirectory `json:"directories"`
}

func runtimeDirectoryPath(path string) bool {
	return path == "/run/apadana" || path == postgresSocket
}

func validRuntimeOwnership(r runtimeOwnership) bool {
	if r.Version != 1 || !uuid(r.BootID) || r.PreviousBootID != "" && (!uuid(r.PreviousBootID) || r.PreviousBootID == r.BootID) || (r.Phase != "planned" && r.Phase != "complete") || len(r.Directories) != 2 {
		return false
	}
	seen := map[string]bool{}
	for _, d := range r.Directories {
		if !runtimeDirectoryPath(d.Path) || seen[d.Path] || d.Inode == 0 || d.Mode != 0755 {
			return false
		}
		if d.Path == "/run/apadana" && (d.UID != 0 || d.GID != 0) || d.Path == postgresSocket && (d.UID == 0 || d.GID == 0) {
			return false
		}
		seen[d.Path] = true
	}
	return seen["/run/apadana"] && seen[postgresSocket]
}

func sealRuntimeOwnership(r runtimeOwnership, seed [32]byte) ([]byte, error) {
	if !validRuntimeOwnership(r) || seed == ([32]byte{}) {
		return nil, ErrInvalid
	}
	body, e := json.Marshal(r)
	if e != nil {
		return nil, ErrStorage
	}
	key := ed25519.NewKeyFromSeed(seed[:])
	defer clear(key)
	sig := ed25519.Sign(key, append([]byte(runtimeReceiptDomain), body...))
	return json.Marshal(signedOwnership{base64.StdEncoding.EncodeToString(body), base64.StdEncoding.EncodeToString(sig)})
}

func openRuntimeOwnership(raw []byte, seed [32]byte) (runtimeOwnership, error) {
	var out runtimeOwnership
	var envelope signedOwnership
	if decodeStrict(raw, 8192, &envelope) != nil || seed == ([32]byte{}) {
		return out, ErrDrift
	}
	body, e := base64.StdEncoding.Strict().DecodeString(envelope.Body)
	if e != nil || len(body) > 4096 || base64.StdEncoding.EncodeToString(body) != envelope.Body {
		return out, ErrDrift
	}
	sig, e := base64.StdEncoding.Strict().DecodeString(envelope.Signature)
	if e != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != envelope.Signature {
		return out, ErrDrift
	}
	key := ed25519.NewKeyFromSeed(seed[:])
	defer clear(key)
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), append([]byte(runtimeReceiptDomain), body...), sig) || decodeStrict(body, 4096, &out) != nil || !validRuntimeOwnership(out) || !bytes.Equal(body, mustJSON(out)) {
		return runtimeOwnership{}, ErrDrift
	}
	return out, nil
}
