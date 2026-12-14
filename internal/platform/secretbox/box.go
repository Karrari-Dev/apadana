package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	KindWireGuardPSK        = "wireguard.psk.v1"
	KindWireGuardPrivateKey = "wireguard.client-private.v1"
	formatVersion           = uint8(1)
	maxKeys                 = 8
)

var (
	ErrInvalid = errors.New("secretbox: invalid input")
	ErrKeyring = errors.New("secretbox: keyring unavailable")
	ErrOpen    = errors.New("secretbox: authentication failed")
)

type Binding struct {
	SecretID, NodeID, ResourceID            string
	Generation, CredentialRevision, Version int64
	Kind                                    string
}

type Envelope struct {
	Format     uint8
	KeyID      string
	Nonce      [12]byte
	Ciphertext [48]byte
}

type Box struct {
	activeID string
	keys     map[string]cipher.AEAD
}

func (Box) String() string               { return "secretbox.Box[redacted]" }
func (Box) GoString() string             { return "secretbox.Box[redacted]" }
func (b Box) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, b.String()) }
func (Envelope) String() string          { return "secretbox.Envelope[redacted]" }
func (Envelope) GoString() string        { return "secretbox.Envelope[redacted]" }

func New(keys map[string][32]byte, activeKeyID string) (*Box, error) {
	if len(keys) < 1 || len(keys) > maxKeys || !validUUID(activeKeyID) {
		return nil, ErrInvalid
	}
	if _, ok := keys[activeKeyID]; !ok {
		return nil, ErrInvalid
	}
	var seen [maxKeys][32]byte
	defer func() { clear(seen[:]) }()
	b := &Box{activeID: activeKeyID, keys: make(map[string]cipher.AEAD, len(keys))}
	n := 0
	for id, material := range keys {
		if !validUUID(id) || zero(material[:]) {
			clear(material[:])
			return nil, ErrInvalid
		}
		for i := 0; i < n; i++ {
			if subtle.ConstantTimeCompare(material[:], seen[i][:]) == 1 {
				clear(material[:])
				return nil, ErrInvalid
			}
		}
		seen[n] = material
		n++
		block, err := aes.NewCipher(material[:])
		clear(material[:])
		if err != nil {
			return nil, ErrInvalid
		}
		aead, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, ErrInvalid
		}
		b.keys[id] = aead
	}
	return b, nil
}

func ValidateBinding(b Binding) error {
	if !validUUID(b.SecretID) || !validUUID(b.NodeID) || !validUUID(b.ResourceID) ||
		b.Generation <= 0 || b.CredentialRevision <= 0 || b.Version <= 0 ||
		(b.Kind != KindWireGuardPSK && b.Kind != KindWireGuardPrivateKey) {
		return ErrInvalid
	}
	return nil
}

func ValidateEnvelope(e Envelope) error {
	if e.Format != formatVersion || !validUUID(e.KeyID) {
		return ErrInvalid
	}

	return nil
}

func (b *Box) ActiveID() string {
	if b == nil {
		return ""
	}
	return b.activeID
}

func (b *Box) Seal(binding Binding, material [32]byte) (Envelope, error) {
	defer clear(material[:])
	if b == nil || ValidateBinding(binding) != nil || zero(material[:]) {
		return Envelope{}, ErrInvalid
	}
	aead, ok := b.keys[b.activeID]
	if !ok || aead == nil {
		return Envelope{}, ErrInvalid
	}
	e := Envelope{Format: formatVersion, KeyID: b.activeID}
	aad := associatedData(binding, e)
	defer clear(aad)
	sealed := aead.Seal(nil, nil, material[:], aad)
	defer clear(sealed)
	if len(sealed) != len(e.Nonce)+len(e.Ciphertext) {
		return Envelope{}, ErrInvalid
	}
	copy(e.Nonce[:], sealed[:len(e.Nonce)])
	copy(e.Ciphertext[:], sealed[len(e.Nonce):])
	return e, nil
}

func (b *Box) Open(binding Binding, e Envelope) ([32]byte, error) {
	if b == nil || ValidateBinding(binding) != nil || ValidateEnvelope(e) != nil {
		return [32]byte{}, ErrOpen
	}
	aead, ok := b.keys[e.KeyID]
	if !ok || aead == nil {
		return [32]byte{}, ErrOpen
	}
	var sealed [60]byte
	copy(sealed[:12], e.Nonce[:])
	copy(sealed[12:], e.Ciphertext[:])
	defer clear(sealed[:])
	aad := associatedData(binding, e)
	defer clear(aad)

	var scratch [32]byte
	defer clear(scratch[:])
	plain, err := aead.Open(scratch[:0], nil, sealed[:], aad)
	if err != nil || len(plain) != 32 || zero(plain) {
		clear(plain)
		return [32]byte{}, ErrOpen
	}
	var out [32]byte
	copy(out[:], plain)
	clear(plain)
	return out, nil
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	nonzero := false
	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
			continue
		}
		if !((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')) {
			return false
		}
		nonzero = nonzero || s[i] != '0'
	}
	return nonzero
}

func zero(b []byte) bool {
	var v byte
	for _, x := range b {
		v |= x
	}
	return v == 0
}

func associatedData(b Binding, e Envelope) []byte {
	out := make([]byte, 0, 256)
	out = append(out, "APADANA\x00secretbox\x00v1\x00"...)
	out = append(out, e.Format)
	for _, s := range []string{e.KeyID, b.SecretID, b.NodeID, b.ResourceID} {
		out = binary.BigEndian.AppendUint16(out, uint16(len(s)))
		out = append(out, s...)
	}
	out = binary.BigEndian.AppendUint64(out, uint64(b.Generation))
	out = binary.BigEndian.AppendUint64(out, uint64(b.CredentialRevision))
	out = binary.BigEndian.AppendUint64(out, uint64(b.Version))
	out = binary.BigEndian.AppendUint16(out, uint16(len(b.Kind)))
	out = append(out, b.Kind...)
	return out
}
