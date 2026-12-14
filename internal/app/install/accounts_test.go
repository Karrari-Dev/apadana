package install

import "testing"

func TestInstallAccountInventoryRejectsAmbiguousOwnership(t *testing.T) {
	for _, raw := range []string{"apadana:x:101:101:x:/nonexistent:/usr/sbin/nologin\napadana:x:102:102:x:/nonexistent:/usr/sbin/nologin\n", "bad:x:not-an-id:101:x:/:/bin/sh\n"} {
		if _, e := parseAccounts([]byte(raw), false); e == nil {
			t.Fatal("ambiguous account inventory accepted")
		}
	}
}

func TestInstallAccountInventorySelectsUnusedIdentity(t *testing.T) {
	p, e := parseAccounts([]byte("root:x:0:0:root:/root:/bin/bash\npostgres:x:999:999:PostgreSQL:/var/lib/postgresql:/bin/bash\n"), false)
	if e != nil {
		t.Fatal(e)
	}
	g, e := parseAccounts([]byte("root:x:0:\npostgres:x:999:\n"), true)
	if e != nil {
		t.Fatal(e)
	}
	if u, v, e := freeIdentity(p, g); e != nil || u != 998 || v != 998 {
		t.Fatal("free identity selection changed")
	}
}
