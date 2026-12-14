//go:build linux

package install

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInstallRootShadowAccountMarkerWithActualTools(t *testing.T) {
	d := installFileFixture(t)
	for _, name := range []string{"etc/default", "usr/sbin", "root", "var/log"} {
		if err := os.MkdirAll(filepath.Join(d, name), 0755); err != nil {
			t.Fatal("synthetic chroot directory unavailable")
		}
	}
	files := map[string]string{
		"etc/passwd":          "root:x:0:0:synthetic root:/root:/usr/sbin/nologin\n",
		"etc/group":           "root:x:0:\n",
		"etc/shadow":          "root:!:20000:0:99999:7:::\n",
		"etc/gshadow":         "root:!::\n",
		"etc/nsswitch.conf":   "passwd: files\ngroup: files\nshadow: files\n",
		"etc/login.defs":      "SYS_UID_MIN 100\nSYS_UID_MAX 999\nSYS_GID_MIN 100\nSYS_GID_MAX 999\nCREATE_HOME no\nCREATE_MAIL_SPOOL no\nSUB_UID_COUNT 0\nSUB_GID_COUNT 0\n",
		"etc/default/useradd": "GROUP=100\nHOME=/nonexistent\nINACTIVE=-1\nEXPIRE=\nSHELL=/usr/sbin/nologin\nSKEL=/nonexistent\nCREATE_MAIL_SPOOL=no\n",
		"etc/shells":          "/usr/sbin/nologin\n",
		"usr/sbin/nologin":    "synthetic shell placeholder; never executed\n",
	}
	for name, value := range files {
		mode := os.FileMode(0644)
		if name == "etc/shadow" || name == "etc/gshadow" {
			mode = 0600
		} else if name == "usr/sbin/nologin" {
			mode = 0755
		}
		if err := os.WriteFile(filepath.Join(d, name), []byte(value), mode); err != nil {
			t.Fatal("synthetic account input unavailable")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := runDiscard(ctx, toolGroupadd, "--root", d, "--system", "--gid", "987", "apadana"); err != nil {
		t.Fatal("actual shadow group fixture failed")
	}
	before, err := os.ReadFile(filepath.Join(d, "etc/passwd"))
	if err != nil {
		t.Fatal("synthetic passwd unavailable")
	}
	args := []string{"--root", d, "--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--uid", "987", "--gid", "987", "--comment", "APADANA:" + accountMarkerTestNode, "apadana"}
	if err = runDiscard(ctx, toolUseradd, args...); !errors.Is(err, ErrDependency) {
		t.Fatal("actual shadow accepted the invalid colon marker")
	}
	after, err := os.ReadFile(filepath.Join(d, "etc/passwd"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("rejected marker changed synthetic passwd")
	}

	args[len(args)-2] = ownedAccountComment(accountMarkerTestNode)
	if err = runDiscard(ctx, toolUseradd, args...); err != nil {
		t.Fatal("actual shadow rejected the delimiter-safe ownership marker")
	}
	after, err = os.ReadFile(filepath.Join(d, "etc/passwd"))
	if err != nil {
		t.Fatal("created synthetic passwd unavailable")
	}
	users, err := parseAccounts(after, false)
	u, ok := users["apadana"]
	if err != nil || !ok || len(users) != 2 || u.id != 987 || u.group != 987 || u.comment != ownedAccountComment(accountMarkerTestNode) || u.home != "/nonexistent" || u.shell != "/usr/sbin/nologin" {
		t.Fatal("actual shadow account does not round-trip production ownership")
	}
}
