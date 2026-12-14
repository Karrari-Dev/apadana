//go:build linux

package ocserv

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestApplyLoginsPublishesHashedAccountsFromEmpty(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ocserv.conf"), []byte(renderConfig(dir, ProductSettings())), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "passwd")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	logins := []Login{{Name: "Tester", Password: []byte("samplePassword7")}, {Name: "Second", Password: []byte("anotherPassword9")}}
	if err := ApplyLogins(dir, logins); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil || !validRenderedPasswd(body, logins) || bytes.Contains(body, logins[0].Password) {
		t.Fatal("did not publish the expected hashes")
	}
	if err = ApplyLogins(dir, logins); err != nil {
		t.Fatal(err)
	}
	same, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(body, same) {
		t.Fatal("unchanged credentials altered the file")
	}
	if err = ApplyLogins(dir, nil); err != nil {
		t.Fatal(err)
	}
	empty, err := os.ReadFile(path)
	if err != nil || len(empty) != 0 {
		t.Fatal("intentional empty set did not clear the file")
	}
}
