package sslhost

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
)

const ImportPrefix = "import "
const MaxPEM = 64 << 10

type ImportRequest struct {
	Surface         string
	ResellerID      int64
	Hostname        string
	CertificatePath string
	PrivateKeyPath  string
}

var importErrors = map[string]string{
	"path":             "certificate and private key require different absolute file paths",
	"certificate-file": "certificate file could not be read; check that it exists and is a regular file",
	"private-key-file": "private key file could not be read; check that it exists and is a regular file",
	"certificate-pair": "certificate or private key is not valid PEM, or the files do not match",
	"certificate-host": "certificate does not match the domain",
	"certificate-date": "certificate is expired or not yet valid",
	"storage":          "the server could not save the validated certificate",
	"helper":           "the server certificate helper is unavailable",
}

func ImportError(code string) error {
	msg := importErrors[code]
	if msg == "" {
		msg = importErrors["helper"]
	}
	return errors.New(msg)
}

func ImportCode(err error) string {
	if err == nil {
		return ""
	}
	for code, msg := range importErrors {
		if err.Error() == msg {
			return code
		}
	}
	return "helper"
}

func (r ImportRequest) Line() (string, error) {
	if !r.Valid() {
		return "", ImportError("path")
	}
	b, err := json.Marshal(r)
	if err != nil {
		return "", ImportError("path")
	}
	return ImportPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

func (r ImportRequest) Valid() bool {
	host, err := Hostname(r.Hostname)
	return err == nil && host == r.Hostname && r.ResellerID >= 0 &&
		(r.Surface == "panel" || r.Surface == "subscription") &&
		safePath(r.CertificatePath) && safePath(r.PrivateKeyPath) && r.CertificatePath != r.PrivateKeyPath
}

func safePath(p string) bool {
	return len(p) > 1 && len(p) <= 4096 && filepath.IsAbs(p) && filepath.Clean(p) == p &&
		!strings.ContainsAny(p, "\x00\r\n") && !strings.HasPrefix(p, "/proc/") &&
		!strings.HasPrefix(p, "/sys/") && !strings.HasPrefix(p, "/dev/")
}

func ParseImport(line string) (ImportRequest, error) {
	raw, ok := strings.CutPrefix(line, ImportPrefix)
	var req ImportRequest
	if !ok || len(raw) > 32<<10 {
		return req, ImportError("path")
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || json.Unmarshal(b, &req) != nil || !req.Valid() {
		return ImportRequest{}, ImportError("path")
	}
	return req, nil
}
