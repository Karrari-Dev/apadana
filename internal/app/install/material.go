package install

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"

	"apadana.local/apadana/internal/platform/secretbox"
	"apadana.local/apadana/internal/protocols/wireguard"
)

type material struct {
	Schema      int      `json:"schema"`
	NodeID      string   `json:"node_id"`
	InterfaceID string   `json:"interface_id"`
	NamespaceID string   `json:"namespace_id"`
	ProtocolID  string   `json:"protocol_id"`
	Protocol    [32]byte `json:"protocol"`
	WGPrivate   [32]byte `json:"wg_private"`
	WGPublic    [32]byte `json:"wg_public"`
}

func (material) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "install.Material[redacted]") }
func (m *material) clear() {
	if m == nil {
		return
	}
	clear(m.Protocol[:])
	clear(m.WGPrivate[:])
	clear(m.WGPublic[:])
}
func newMaterial() (material, [32]byte, error) {
	var m material
	var seed [32]byte
	fail := func() (material, [32]byte, error) {
		m.clear()
		clear(seed[:])
		return material{}, [32]byte{}, ErrStorage
	}
	m.Schema = 2
	for _, p := range []*string{&m.NodeID, &m.InterfaceID, &m.NamespaceID, &m.ProtocolID} {
		id, e := randomID()
		if e != nil {
			return fail()
		}
		*p = id
	}
	for _, b := range [][]byte{m.Protocol[:], seed[:]} {
		if _, e := io.ReadFull(rand.Reader, b); e != nil {
			return fail()
		}
	}
	keys, e := wireguard.GenerateClientKeys()
	if e != nil {
		return fail()
	}
	m.WGPrivate, m.WGPublic = keys.PrivateKey, keys.PublicKey
	keys.Clear()
	if !validMaterial(m) || seed == ([32]byte{}) || seed == m.Protocol || seed == m.WGPrivate {
		return fail()
	}
	return m, seed, nil
}
func validMaterial(m material) bool {
	if m.Schema != 2 {
		return false
	}
	seen := map[string]bool{}
	for _, id := range []string{m.NodeID, m.InterfaceID, m.NamespaceID, m.ProtocolID} {
		if !uuid(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	pub, e := wireguard.PublicFromPrivate(m.WGPrivate)
	if e != nil || pub != m.WGPublic || m.WGPrivate == m.Protocol {
		return false
	}
	box, e := secretbox.New(map[string][32]byte{m.ProtocolID: m.Protocol}, m.ProtocolID)
	return e == nil && box != nil
}
func uuid(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i, c := range id {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return id != "00000000-0000-0000-0000-000000000000"
}
func parseMaterial(raw []byte) (material, error) {
	var m material
	if decodeStrict(raw, 8192, &m) != nil || !validMaterial(m) {
		m.clear()
		return material{}, ErrDrift
	}
	canonical, e := json.Marshal(m)
	defer clear(canonical)
	if e != nil {
		return material{}, ErrDrift
	}
	return m, nil
}

func protocolKeyring(m material) ([]byte, error) {
	if !validMaterial(m) {
		return nil, ErrInvalid
	}
	return json.Marshal(struct {
		Format int    `json:"format_version"`
		Active string `json:"active_key_id"`
		Keys   []struct {
			ID  string `json:"id"`
			Key string `json:"key_base64"`
		} `json:"keys"`
	}{1, m.ProtocolID, []struct {
		ID  string `json:"id"`
		Key string `json:"key_base64"`
	}{{m.ProtocolID, base64.StdEncoding.EncodeToString(m.Protocol[:])}}})
}
