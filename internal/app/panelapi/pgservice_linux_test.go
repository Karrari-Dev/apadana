//go:build linux

package panelapi

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sys/unix"
)

func TestPanelPGAnonymousServiceSealedAndClosed(t *testing.T) {
	pin, closeFile, err := fixedPGService()
	if err != nil {
		t.Fatal("anonymous fixed service unavailable")
	}
	defer closeFile()
	const prefix = "service=apadana-fixed-peer servicefile=/proc/self/fd/"
	if !strings.HasPrefix(pin, prefix) {
		t.Fatal("service is not fixed anonymous input")
	}
	fd, err := strconv.Atoi(strings.TrimPrefix(pin, prefix))
	if err != nil {
		t.Fatal("invalid anonymous descriptor")
	}
	seals, err := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
	if err != nil || seals != unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL {
		t.Fatal("anonymous service is not fully sealed")
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("anonymous service can leak across exec")
	}
	for _, change := range []func() error{func() error { _, e := unix.Write(fd, []byte("host=foreign")); return e }, func() error { return unix.Ftruncate(fd, 0) }, func() error { return unix.Ftruncate(fd, 4096) }} {
		if !errors.Is(change(), unix.EPERM) {
			t.Fatal("sealed service allowed mutation")
		}
	}
	path := strings.TrimPrefix(pin, "service=apadana-fixed-peer servicefile=")
	raw, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, []byte("[apadana-fixed-peer]\n")) {
		t.Fatal("fixed service contents changed")
	}
	cfg, err := pgxpool.ParseConfig("host=/run/postgresql user=apadana_test dbname=apadana_go_test password='' passfile=/dev/null sslmode=disable " + pin)
	if err != nil || cfg.ConnConfig.Host != "/run/postgresql" || cfg.ConnConfig.Password != "" {
		t.Fatal("pinned pgx did not parse fixed empty service")
	}
	closeFile()
	closeFile()
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatal("anonymous service descriptor retained")
	}
}

func TestPanelPGPoolConfigDoesNotLeakAnonymousDescriptors(t *testing.T) {
	before, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal("cannot inspect own descriptors")
	}
	for range 32 {
		if _, err := poolConfig(PGConfig{SocketDirectory: "/run/postgresql", Database: "apadana_go_test", User: "apadana_test", MaxConns: 8}); err != nil {
			t.Fatal("fixed peer pool config failed")
		}
	}
	after, err := os.ReadDir("/proc/self/fd")
	if err != nil || len(after) != len(before) {
		t.Fatal("pool parser leaked anonymous service descriptors")
	}
}
