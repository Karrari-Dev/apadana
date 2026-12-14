//go:build linux

package backup

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDispatchRunsTheJobInItsOwnUnit(t *testing.T) {
	prev := startJob
	defer func() { startJob = prev }()
	var unit string
	var argv []string
	startJob = func(u string, a []string) error {
		unit, argv = u, a
		return nil
	}
	id := "0b2f4c1e-9a7d-4e3b-8c6a-1d2e3f4a5b6c"
	Dispatch("/var/lib/apadana/local-node", 998, 998, "create:"+id)
	if unit != "apadana-backup-create-"+id {
		t.Fatalf("unit %q", unit)
	}
	want := []string{"backup-job", "--journal", "/var/lib/apadana/local-node", "--uid", "998", "--gid", "998", "--command", "create:" + id}
	if len(argv) != len(want)+1 || !slices.Equal(argv[1:], want) || !filepath.IsAbs(argv[0]) {
		t.Fatalf("argv %v", argv)
	}
}

func TestDispatchRefusesAMalformedCommand(t *testing.T) {
	prev := startJob
	defer func() { startJob = prev }()
	called := false
	startJob = func(string, []string) error {
		called = true
		return nil
	}
	for _, body := range []string{"", "create:x", "drop:0b2f4c1e-9a7d-4e3b-8c6a-1d2e3f4a5b6c", "create:0b2f4c1e-9a7d-4e3b-8c6a-1d2e3f4a5b6c;id"} {
		Dispatch("/var/lib/apadana/local-node", 998, 998, body)
	}
	Dispatch("relative", 998, 998, "create:0b2f4c1e-9a7d-4e3b-8c6a-1d2e3f4a5b6c")
	Dispatch("/var/lib/apadana/local-node", 0, 998, "create:0b2f4c1e-9a7d-4e3b-8c6a-1d2e3f4a5b6c")
	if called {
		t.Fatal("a malformed command started a job")
	}
}

func TestAnUnreadableIdentityFileNamesThePath(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	dir := t.TempDir()
	root := strings.TrimPrefix(filepath.Join(dir, "etc", "apadana"), "/")
	if err := os.MkdirAll("/"+root, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join("/"+root, "panel-api.json")
	if err := os.WriteFile(file, []byte("{}"), 0o000); err != nil {
		t.Fatal(err)
	}
	prev := identityRoots
	identityRoots = append([]string{root}, prev...)
	defer func() { identityRoots = prev }()
	err := packIdentity(filepath.Join(dir, "out.tar.gz"), os.Getuid(), os.Getgid())
	if err == nil || !strings.Contains(err.Error(), "read "+file) || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("err %v, want the unreadable path named", err)
	}
}

func TestFirstErrorKeepsOnlyTheErrorLine(t *testing.T) {
	text := "psql:<stdin>:12: ERROR:  relation \"users\" does not exist\nLINE 1: COPY users FROM stdin;\nCONTEXT:  COPY users, line 1: \"row data\"\n"
	if got := firstError(text); got != `ERROR:  relation "users" does not exist` {
		t.Fatalf("got %q", got)
	}
	if got := firstError("CONTEXT: row\n"); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestRestoreLocksTheDatabaseBeforeTheDump(t *testing.T) {
	body, err := io.ReadAll(restoreInput(strings.NewReader("DROP TABLE IF EXISTS public.users;\n")))
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	term := strings.Index(text, "pg_terminate_backend")
	lock := strings.Index(text, "IN ACCESS EXCLUSIVE MODE")
	drop := strings.Index(text, "DROP TABLE")
	if term < 0 || lock < term || drop < lock {
		t.Fatalf("restore input order wrong:\n%s", text)
	}
}
