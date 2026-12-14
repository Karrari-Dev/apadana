package identity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"strings"
	"time"
)

func totpCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	value := bin % 1000000
	out := make([]byte, 6)
	for i := 5; i >= 0; i-- {
		out[i] = byte('0' + value%10)
		value /= 10
	}
	return string(out)
}

func totpMatches(secret []byte, code string, now time.Time, last int64) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	for _, ch := range code {
		if ch < '0' || ch > '9' {
			return 0, false
		}
	}
	step := now.Unix() / 30
	for _, candidate := range []int64{step - 1, step, step + 1} {
		if candidate <= 0 || candidate <= last {
			continue
		}
		if hmac.Equal([]byte(totpCode(secret, candidate)), []byte(code)) {
			return candidate, true
		}
	}
	return 0, false
}

func newTOTPSecret() (string, []byte, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	text := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	return text, raw, nil
}

func decodeTOTPSecret(text string) ([]byte, error) {
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(text)))
}

func provisioningURI(username, secret string) string {
	return "otpauth://totp/Apadana:" + username + "?secret=" + secret + "&issuer=Apadana&digits=6&period=30"
}

func backupCodes() ([]string, string, error) {
	codes := make([]string, 0, 8)
	hashes := make([]string, 0, 8)
	for i := 0; i < 8; i++ {
		var raw [4]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, "", err
		}
		code := strings.ToUpper(hexBytes(raw[:]))
		codes = append(codes, code)
		hashes = append(hashes, hashBackup(code))
	}
	return codes, strings.Join(hashes, ","), nil
}

func hashBackup(code string) string {
	sum := sha256.Sum256([]byte(strings.ToUpper(strings.TrimSpace(code))))
	return hexBytes(sum[:])
}

func takeBackup(stored, code string) (string, bool) {
	want := hashBackup(code)
	parts := strings.Split(stored, ",")
	next := make([]string, 0, len(parts))
	found := false
	for _, item := range parts {
		if item == "" {
			continue
		}
		if !found && hmac.Equal([]byte(item), []byte(want)) {
			found = true
			continue
		}
		next = append(next, item)
	}
	if !found {
		return stored, false
	}
	return strings.Join(next, ","), true
}

func hexBytes(raw []byte) string {
	const digits = "0123456789ABCDEF"
	out := make([]byte, len(raw)*2)
	for i, b := range raw {
		out[i*2] = digits[b>>4]
		out[i*2+1] = digits[b&0x0f]
	}
	return string(out)
}
