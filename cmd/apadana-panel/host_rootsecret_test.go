package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRootPasswordFileTravelsOnStdin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("Root0wned\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--config", "c.json", "--password-file", path, "--username", "boss"},
		{"--config", "c.json", "--password-file=" + path, "--username", "boss"},
	} {
		next, secret, ok := rootSecretArgs("reset-admin", args)
		want := []string{"--config", "c.json", "--password-file", "-", "--username", "boss"}
		if !ok || secret != "Root0wned" || !reflect.DeepEqual(next, want) {
			t.Fatalf("%v -> %v %q %v", args, next, secret, ok)
		}
	}
	if _, _, ok := rootSecretArgs("reset-admin", []string{"--password-file", "-"}); ok {
		t.Fatal("stdin was accepted from the root caller")
	}
	if _, _, ok := rootSecretArgs("reset-admin", []string{"--password-file", path, "--password-file", path}); ok {
		t.Fatal("two password files were accepted")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := rootSecretArgs("reset-admin", []string{"--password-file", path}); ok {
		t.Fatal("a readable password file was accepted")
	}
	if next, secret, ok := rootSecretArgs("info", []string{"--password-file", path}); !ok || secret != "" || len(next) != 2 {
		t.Fatal("other commands were changed")
	}
	got, err := readSecret(strings.NewReader("Piped1\n"))
	if err != nil || got != "Piped1" {
		t.Fatal("stdin secret was not read")
	}
	if _, err = readSecret(strings.NewReader(strings.Repeat("a", 1030))); err == nil {
		t.Fatal("oversized stdin secret was accepted")
	}
}
