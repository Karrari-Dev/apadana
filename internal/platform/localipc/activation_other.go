//go:build !linux

package localipc

import (
	"os"
	"strings"
)

func Activated(_ string, _ uint32, _ uint32) (*Listener, bool, error) {
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "LISTEN_") {
			return nil, true, ErrUnsupported
		}
	}
	return nil, false, nil
}
