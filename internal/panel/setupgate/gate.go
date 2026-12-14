package setupgate

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"sync"
)

var (
	ErrInvalid = errors.New("setup token rejected")
	ErrDone    = errors.New("setup closed")
)

func Token() (string, [32]byte, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", [32]byte{}, err
	}
	text := hex.EncodeToString(raw[:])
	return text, Digest(text), nil
}

func Digest(token string) [32]byte {
	return sha256.Sum256([]byte(token))
}

func Accept(stored []byte, token string) bool {
	sum := Digest(token)
	if len(stored) != len(sum) {
		var blank [32]byte
		subtle.ConstantTimeCompare(blank[:], sum[:])
		return false
	}
	return subtle.ConstantTimeCompare(stored, sum[:]) == 1
}

type Memory struct {
	mu    sync.Mutex
	hash  []byte
	admin bool
}

func (m *Memory) Put(hash []byte) {
	m.mu.Lock()
	m.hash = append([]byte(nil), hash...)
	m.admin = false
	m.mu.Unlock()
}

func (m *Memory) Submit(token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.admin {
		return ErrDone
	}
	if !Accept(m.hash, token) {
		return ErrInvalid
	}
	m.hash = nil
	m.admin = true
	return nil
}

func (m *Memory) Rotate() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.admin {
		return "", ErrDone
	}
	text, hash, err := Token()
	if err != nil {
		return "", err
	}
	m.hash = hash[:]
	return text, nil
}
