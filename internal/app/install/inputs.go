package install

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type inputs struct {
	admin     adminInput
	setupHash string
	release   releaseInput
	files     []inputFile
}

func (inputs) Format(s fmt.State, _ rune)    { _, _ = io.WriteString(s, "install.Inputs[redacted]") }
func (inputFile) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "install.InputFile[redacted]") }

func (v *inputs) clear() {
	if v == nil {
		return
	}
	for i := range v.files {
		clear(v.files[i].data)
		v.files[i].data = nil
	}
	v.admin = adminInput{}
}
func hexLower(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func parseRelease(raw []byte) (releaseInput, error) {
	r, e := parseRecordedRelease(raw)
	if e != nil || r.Version != Version {
		return releaseInput{}, ErrInvalid
	}
	return r, nil
}
func parseRecordedRelease(raw []byte) (releaseInput, error) {
	var r releaseInput
	if !requiredObject(raw, "schema_version", "version", "build_id", "commit", "sha256") || decodeStrict(raw, 4096, &r) != nil || r.SchemaVersion != 1 || !releaseVersion(r.Version) || !hexLower(r.BuildID, 64) || !hexLower(r.Commit, 40) || !hexLower(r.SHA256, 64) {
		return releaseInput{}, ErrInvalid
	}
	return r, nil
}
func releaseVersion(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 3 || len(v) > 32 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 1 && p[0] == '0' {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}
func parseAdmin(raw []byte) (adminInput, error) {
	var a adminInput
	if !requiredObject(raw, "username", "password") || decodeStrict(raw, 4096, &a) != nil || len(a.Username) < 3 || len(a.Username) > 64 || utf8.RuneCountInString(a.Password) < 12 || len(a.Password) > 1024 {
		return adminInput{}, ErrInvalid
	}
	for i, c := range a.Username {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || i > 0 && (c == '_' || c == '-')) {
			return adminInput{}, ErrInvalid
		}
	}
	letter, digit := false, false
	for _, r := range a.Password {
		letter = letter || unicode.IsLetter(r)
		digit = digit || unicode.IsDigit(r)
	}
	if !letter || !digit {
		return adminInput{}, ErrInvalid
	}
	return a, nil
}

func collectInputs(r Request) (inputs, error) {
	var e error
	if r, e = validateRequest(r); e != nil {
		return inputs{}, e
	}
	var in inputs
	fail := func(e error) (inputs, error) { in.clear(); return inputs{}, e }
	var paths []string
	if panelHTTPS(r) {
		paths = append(paths, r.TLSCertificateFile, r.TLSPrivateKeyFile)
	}
	paths = append(paths, r.ReleaseProofFile)
	for _, p := range paths {
		b, e := privateInput(p, maxInputBytes)
		if e != nil {
			return fail(e)
		}
		in.files = append(in.files, inputFile{path: p, data: b, hash: sha256.Sum256(b)})
	}
	in.setupHash = r.SetupTokenHash
	if in.release, e = parseRelease(in.files[len(in.files)-1].data); e != nil {
		return fail(e)
	}
	if panelHTTPS(r) {
		pair, e := tls.X509KeyPair(in.files[0].data, in.files[1].data)
		if e != nil || len(pair.Certificate) == 0 {
			return fail(ErrInvalid)
		}
		cert, e := x509.ParseCertificate(pair.Certificate[0])
		u, _ := url.Parse(r.Origin)
		now := time.Now()
		if e != nil || cert.VerifyHostname(u.Hostname()) != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return fail(ErrInvalid)
		}
	}
	return in, nil
}

func inputBaseCount(r Request) int {
	if panelHTTPS(r) {
		return 3
	}
	return 1
}

func validInputLayout(r Request, in inputs) bool {
	return len(in.files) == inputBaseCount(r)
}
func planDigest(r Request, files []inputFile) ([32]byte, error) {
	b, e := json.Marshal(requestWire(r))
	if e != nil {
		return [32]byte{}, ErrInvalid
	}
	defer clear(b)
	h := sha256.New()
	_, _ = h.Write([]byte("apadana.install.request.v1\x00"))
	_, _ = h.Write(b)
	for _, f := range files {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(f.path))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(f.hash[:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}
func releaseHash(r releaseInput) ([32]byte, error) {
	var out [32]byte
	b, e := hex.DecodeString(r.SHA256)
	if e != nil || len(b) != 32 || strings.ToLower(r.SHA256) != r.SHA256 {
		return out, ErrInvalid
	}
	copy(out[:], b)
	return out, nil
}
