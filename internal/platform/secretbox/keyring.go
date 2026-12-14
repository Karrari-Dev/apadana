package secretbox

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
)

const maxKeyringBytes = 4096

func parseKeyring(raw []byte) (*Box, error) {
	box, key, err := parseKeyringKey(raw)
	clear(key[:])
	return box, err
}

func parseKeyringKey(raw []byte) (*Box, [32]byte, error) {
	if len(raw) == 0 || len(raw) > maxKeyringBytes {
		return nil, [32]byte{}, ErrKeyring
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !delimiter(d, '{') {
		return nil, [32]byte{}, ErrKeyring
	}
	seen := make(map[string]bool, 3)
	keys := make(map[string][32]byte)
	defer func() {
		for id := range keys {
			keys[id] = [32]byte{}
			delete(keys, id)
		}
	}()
	var active string
	for d.More() {
		tok, err := d.Token()
		name, ok := tok.(string)
		if err != nil || !ok || seen[name] {
			return nil, [32]byte{}, ErrKeyring
		}
		seen[name] = true
		switch name {
		case "format_version":
			t, err := d.Token()
			if err != nil || t != json.Number("1") {
				return nil, [32]byte{}, ErrKeyring
			}
		case "active_key_id":
			active, ok = stringToken(d)
			if !ok || !validUUID(active) {
				return nil, [32]byte{}, ErrKeyring
			}
		case "keys":
			if !delimiter(d, '[') {
				return nil, [32]byte{}, ErrKeyring
			}
			for d.More() {
				if len(keys) == maxKeys {
					return nil, [32]byte{}, ErrKeyring
				}
				id, material, valid := parseKey(d)
				if !valid {
					return nil, [32]byte{}, ErrKeyring
				}
				if _, exists := keys[id]; exists {
					clear(material[:])
					return nil, [32]byte{}, ErrKeyring
				}
				keys[id] = material
				clear(material[:])
			}
			if !delimiter(d, ']') || len(keys) == 0 {
				return nil, [32]byte{}, ErrKeyring
			}
		default:
			return nil, [32]byte{}, ErrKeyring
		}
	}
	if len(seen) != 3 || !delimiter(d, '}') {
		return nil, [32]byte{}, ErrKeyring
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, [32]byte{}, ErrKeyring
	}
	activeKey, ok := keys[active]
	if !ok {
		return nil, [32]byte{}, ErrKeyring
	}
	b, err := New(keys, active)
	if err != nil {
		clear(activeKey[:])
		return nil, [32]byte{}, ErrKeyring
	}
	return b, activeKey, nil
}

func parseKey(d *json.Decoder) (string, [32]byte, bool) {
	if !delimiter(d, '{') {
		return "", [32]byte{}, false
	}
	seen := make(map[string]bool, 2)
	var id string
	var material [32]byte
	valid := false
	defer func() { clear(material[:]) }()
	for d.More() {
		t, err := d.Token()
		name, ok := t.(string)
		if err != nil || !ok || seen[name] {
			return "", [32]byte{}, false
		}
		seen[name] = true
		switch name {
		case "id":
			id, ok = stringToken(d)
			if !ok || !validUUID(id) {
				return "", [32]byte{}, false
			}
		case "key_base64":
			encoded, ok := stringToken(d)
			if !ok || len(encoded) != 44 {
				return "", [32]byte{}, false
			}

			var decoded [33]byte
			n, err := base64.StdEncoding.Strict().Decode(decoded[:], []byte(encoded))
			if err == nil && n == 32 && base64.StdEncoding.EncodeToString(decoded[:n]) == encoded && !zero(decoded[:n]) {
				copy(material[:], decoded[:n])
				valid = true
			}
			clear(decoded[:])
			if !valid {
				return "", [32]byte{}, false
			}
		default:
			return "", [32]byte{}, false
		}
	}
	if len(seen) != 2 || !delimiter(d, '}') || !valid {
		return "", [32]byte{}, false
	}
	return id, material, true
}

func delimiter(d *json.Decoder, want json.Delim) bool {
	t, err := d.Token()
	return err == nil && t == want
}

func stringToken(d *json.Decoder) (string, bool) {
	t, err := d.Token()
	s, ok := t.(string)
	return s, err == nil && ok
}
