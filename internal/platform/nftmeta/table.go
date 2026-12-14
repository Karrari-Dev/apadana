package nftmeta

import "errors"

var (
	ErrInvalid     = errors.New("invalid nft table ownership request")
	ErrUnsupported = errors.New("nft table ownership read unsupported")
	ErrVerify      = errors.New("nft table ownership is not verified")
	ErrUnavailable = errors.New("nft table ownership read unavailable")
)

func validName(name string) bool {
	if len(name) == 0 || len(name) > 255 {
		return false
	}
	for i, c := range []byte(name) {
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}
