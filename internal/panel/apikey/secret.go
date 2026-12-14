package apikey

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
)

const secretPrefix = "apadana_"

func newSecret() (string, string, string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", "", err
	}
	secret := secretPrefix + base64.RawURLEncoding.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(secret))
	clear(raw[:])
	return secret, secret[:16], hex.EncodeToString(sum[:]), nil
}

func digest(secret string) (string, bool) {
	if len(secret) != len(secretPrefix)+43 || !hasPrefix(secret) {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(secret[len(secretPrefix):])
	if err != nil || len(raw) != 32 {
		return "", false
	}
	sum := sha256.Sum256([]byte(secret))
	clear(raw)
	return hex.EncodeToString(sum[:]), true
}

func hasPrefix(secret string) bool {
	return subtle.ConstantTimeCompare([]byte(secret[:len(secretPrefix)]), []byte(secretPrefix)) == 1
}

func sameDigest(stored, got string) bool {
	if len(stored) != 64 || len(got) != 64 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(stored), []byte(got)) == 1
}
