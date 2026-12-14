package l2tp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"apadana.local/apadana/internal/domain/command"
)

const (
	passwordKind     = "l2tp.password.v1"
	passwordLength   = 20
	passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	typedPasswordMax = 256
	sealVersion      = 1
	redacted         = "l2tp.Account[REDACTED]"
)

var ErrInvalid = errors.New("invalid l2tp account")

type Material struct {
	KeyID, NodeID, ResourceID, PasswordID string
	Generation, CredentialRevision        int64
	PasswordVersion                       int64
	Now                                   int64
}

type Sealed struct {
	Version    uint8
	KeyID      string
	Nonce      [12]byte
	Ciphertext []byte
}

func (Sealed) String() string                 { return redacted }
func (Sealed) GoString() string               { return redacted }
func (Sealed) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }

func PasswordCiphertextValid(size int) bool {
	const tagSize = 16
	return size >= 4+tagSize && size <= typedPasswordMax*utf8.UTFMax+tagSize
}

func PasswordAccepted(plain []byte) bool {
	if !utf8.Valid(plain) {
		return false
	}
	n := utf8.RuneCount(plain)
	if n < 4 || n > typedPasswordMax {
		return false
	}
	return !strings.ContainsAny(string(plain), "\r\n\t\v\f\x1c\x1d\x1e\u0085\u2028\u2029")
}

func SealPassword(key [32]byte, m Material, plain []byte, entropy io.Reader) (Sealed, error) {
	defer clear(key[:])
	if !validMaterial(m) || zeroBytes(key[:]) || !PasswordAccepted(plain) {
		return Sealed{}, ErrInvalid
	}
	copy := append([]byte(nil), plain...)
	defer clear(copy)
	return seal(m.KeyID, key, aad(m), copy, entropy)
}

func Issue(key [32]byte, m Material, entropy io.Reader) (Sealed, error) {
	defer clear(key[:])
	if !validMaterial(m) || zeroBytes(key[:]) {
		return Sealed{}, ErrInvalid
	}
	plain, err := newPassword(entropy)
	if err != nil {
		return Sealed{}, ErrInvalid
	}
	defer clear(plain)
	sealed, err := seal(m.KeyID, key, aad(m), plain, entropy)
	if err != nil {
		return Sealed{}, ErrInvalid
	}
	return sealed, nil
}

func OpenPassword(key [32]byte, m Material, sealed Sealed) ([]byte, error) {
	defer clear(key[:])
	if !validMaterial(m) {
		return nil, ErrInvalid
	}
	plain, err := open(m.KeyID, key, aad(m), sealed)
	if err != nil {
		clear(plain)
		return nil, ErrInvalid
	}
	if !PasswordAccepted(plain) {
		clear(plain)
		return nil, ErrInvalid
	}
	return plain, nil
}

func validMaterial(m Material) bool {
	return command.ValidID(m.KeyID) && command.ValidID(m.NodeID) && command.ValidID(m.ResourceID) && command.ValidID(m.PasswordID) && m.PasswordID != m.ResourceID && m.Generation > 0 && m.CredentialRevision > 0 && m.PasswordVersion > 0 && m.Now > 0
}

func newPassword(entropy io.Reader) ([]byte, error) {
	out := make([]byte, passwordLength)
	var draw [1]byte
	limit := 256 - (256 % len(passwordAlphabet))
	attempts := 0
	for i := 0; i < passwordLength; {
		attempts++
		if attempts > passwordLength*8 {
			clear(out)
			return nil, ErrInvalid
		}
		if _, err := io.ReadFull(entropy, draw[:]); err != nil {
			clear(out)
			return nil, ErrInvalid
		}
		if int(draw[0]) >= limit {
			continue
		}
		out[i] = passwordAlphabet[int(draw[0])%len(passwordAlphabet)]
		i++
	}
	return out, nil
}

func seal(keyID string, key [32]byte, extra, plain []byte, entropy io.Reader) (Sealed, error) {
	aead, err := gcm(key)
	if err != nil || len(plain) == 0 || len(plain) > typedPasswordMax*utf8.UTFMax {
		return Sealed{}, ErrInvalid
	}
	var nonce [12]byte
	if _, err = io.ReadFull(entropy, nonce[:]); err != nil {
		return Sealed{}, ErrInvalid
	}
	return Sealed{Version: sealVersion, KeyID: keyID, Nonce: nonce, Ciphertext: aead.Seal(nil, nonce[:], plain, extra)}, nil
}

func open(keyID string, key [32]byte, extra []byte, sealed Sealed) ([]byte, error) {
	if sealed.Version != sealVersion || sealed.KeyID != keyID || !PasswordCiphertextValid(len(sealed.Ciphertext)) {
		return nil, ErrInvalid
	}
	aead, err := gcm(key)
	if err != nil {
		return nil, ErrInvalid
	}
	plain, err := aead.Open(nil, sealed.Nonce[:], sealed.Ciphertext, extra)
	if err != nil {
		clear(plain)
		return nil, ErrInvalid
	}
	return plain, nil
}

func gcm(key [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, ErrInvalid
	}
	return cipher.NewGCM(block)
}

func aad(m Material) []byte {
	out := make([]byte, 0, 256)
	out = append(out, "APADANA\x00l2tp-seal\x00v1\x00"...)
	out = append(out, sealVersion)
	for _, s := range []string{m.KeyID, m.PasswordID, m.NodeID, m.ResourceID, passwordKind} {
		out = binary.BigEndian.AppendUint16(out, uint16(len(s)))
		out = append(out, s...)
	}
	out = binary.BigEndian.AppendUint64(out, uint64(m.Generation))
	out = binary.BigEndian.AppendUint64(out, uint64(m.CredentialRevision))
	out = binary.BigEndian.AppendUint64(out, uint64(m.PasswordVersion))
	out = binary.BigEndian.AppendUint64(out, uint64(m.Now))
	sum := sha256.Sum256(out)
	return append([]byte(nil), sum[:]...)
}

func zeroBytes(b []byte) bool {
	var v byte
	for _, x := range b {
		v |= x
	}
	return v == 0
}
