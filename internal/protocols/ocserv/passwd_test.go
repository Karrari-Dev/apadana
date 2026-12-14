package ocserv

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
)

func TestShaCryptVectors(t *testing.T) {
	cases := []struct{ password, setting, want string }{
		{"Hello world!", "$5$saltstring", "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5"},
		{"Hello world!", "$5$rounds=10000$saltstringsaltstring", "$5$rounds=10000$saltstringsaltst$3xv.VbSHBb41AL9AvLeujZkZRBAwqFMz2.opqey6IcA"},
		{"we have a short salt string but not a short password", "$5$rounds=77777$short", "$5$rounds=77777$short$JiO1O3ZpDAxGJeaDIuqCoEFysAe1mZNJRs3pw0KQRd/"},
		{"x", "$5$abcdefghijklmnop", "$5$abcdefghijklmnop$fiUnwzJyCDn7Dx53oezcP81DtfKy73q.P999JrS8fsB"},
	}
	for _, c := range cases {
		if !cryptMatches(c.want, []byte(c.password)) {
			t.Fatalf("%s did not verify", c.want)
		}
		if cryptMatches(c.want, []byte(c.password+"!")) {
			t.Fatalf("%s verified a wrong password", c.want)
		}
	}
}

func TestRenderPasswdKeepsChangesAndDrops(t *testing.T) {
	logins := []Login{{Name: "a", Password: []byte("pass-a")}, {Name: "b", Password: []byte("pass-b")}}
	first, err := RenderPasswd(nil, logins)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(first)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "a:users:$5$") || !strings.HasPrefix(lines[1], "b:users:$5$") {
		t.Fatalf("unexpected file %q", first)
	}
	again, err := RenderPasswd(first, logins)
	if err != nil || !bytes.Equal(first, again) {
		t.Fatal("unchanged logins rewrote hashes")
	}
	rememberMap = map[string]remembered{}
	cold, err := RenderPasswd(first, logins)
	if err != nil || !bytes.Equal(first, cold) {
		t.Fatal("verified hashes were not kept")
	}
	changed, err := RenderPasswd(first, []Login{{Name: "a", Password: []byte("pass-a2")}})
	if err != nil {
		t.Fatal(err)
	}
	hashes := existingHashes(changed)
	if len(hashes) != 1 || !cryptMatches(hashes["a"], []byte("pass-a2")) || cryptMatches(hashes["a"], []byte("pass-a")) {
		t.Fatalf("changed password not applied: %q", changed)
	}
	empty, err := RenderPasswd(changed, nil)
	if err != nil || len(empty) != 0 {
		t.Fatal("empty login list must clear the file")
	}
}

func TestRenderPasswdRejectsTamperedAndDuplicateEntries(t *testing.T) {
	logins := []Login{{Name: "a", Password: []byte("pass-a")}}
	first, _ := RenderPasswd(nil, logins)
	hash := existingHashes(first)["a"]
	duplicated := append(append([]byte(nil), first...), first...)
	rememberMap = map[string]remembered{}
	out, err := RenderPasswd(duplicated, logins)
	if err != nil || existingHashes(out)["a"] == hash {
		t.Fatal("duplicate entry was trusted")
	}
	foreign := []byte("a:users:$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5\n")
	out, err = RenderPasswd(foreign, logins)
	if err != nil || !cryptMatches(existingHashes(out)["a"], []byte("pass-a")) {
		t.Fatal("non-matching entry was kept")
	}
}

func BenchmarkRenderPasswdWarm(b *testing.B) {
	logins := make([]Login, 2000)
	for i := range logins {
		logins[i] = Login{Name: "u" + strconv.Itoa(i), Password: []byte("password-" + strconv.Itoa(i))}
	}
	file, _ := RenderPasswd(nil, logins)
	b.ResetTimer()
	for range b.N {
		_, _ = RenderPasswd(file, logins)
	}
}
