package install

import "crypto/sha256"

type upgradeFile struct {
	Before ownedFile  `json:"before"`
	After  *ownedFile `json:"after,omitempty"`
}

func roleMustStop(role string, allowServe bool) bool {
	switch role {
	case "local-node":
		return true
	case "serve":
		return !allowServe
	default:
		return false
	}
}

func upgradeHash(v any) string       { return hexBytesHash(mustJSON(v)) }
func hexBytesHash(raw []byte) string { h := sha256.Sum256(raw); return hexBytes(h[:]) }

func upgradeOwned(o ownership, path string) (ownedFile, bool) {
	for _, f := range o.Files {
		if f.Path == path {
			return f, true
		}
	}
	return ownedFile{}, false
}
