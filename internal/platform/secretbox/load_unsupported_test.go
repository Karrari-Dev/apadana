//go:build !linux

package secretbox

import "testing"

func TestLoadUnsupportedFailsClosed(t *testing.T) {
	if b, err := Load("private-test-file-not-read"); b != nil || err != ErrKeyring {
		t.Fatal("unsupported loader must fail closed")
	}
}
