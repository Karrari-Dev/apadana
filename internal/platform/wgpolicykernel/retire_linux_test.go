//go:build linux

package wgpolicykernel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"apadana.local/apadana/internal/platform/wgnative"
	"golang.org/x/sys/unix"
)

func TestKernelRetirementAbsentInventory(t *testing.T) {
	cfg, _ := kernelTarget(t)
	for _, name := range []string{"empty", "foreign-unrelated", "wg-present", "ifb-present", "table-present", "invalid-link-json", "null-link-json", "failed-empty-command"} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			run := func(_ context.Context, r execRequest, g wgnative.MutationGuard) ([]byte, error) {
				calls++
				if r.mutation || g != nil || len(r.input) != 0 {
					t.Fatal("retirement observation attempted mutation")
				}
				if r.tool == "ip" {
					switch name {
					case "wg-present":
						return json.Marshal([]any{map[string]any{"ifname": cfg.Native.Name}})
					case "ifb-present":
						return json.Marshal([]any{map[string]any{"ifname": derive(cfg).IFB}})
					case "invalid-link-json":
						return []byte("["), nil
					case "null-link-json":
						return []byte("null"), nil
					case "failed-empty-command":
						return nil, ErrNative
					default:
						return []byte(`[{"ifname":"lo"}]`), nil
					}
				}
				if r.tool != "nft" {
					t.Fatal("unexpected tool")
				}
				if name == "table-present" {
					return json.Marshal(map[string]any{"nftables": []any{map[string]any{"table": map[string]any{"family": "inet", "name": derive(cfg).Table}}}})
				}
				return []byte(`{"nftables":[{"metainfo":{"version":"1.0.9"}},{"table":{"family":"inet","name":"foreign","handle":1}}]}`), nil
			}
			err := retirementKernelAbsent(context.Background(), cfg, run)
			if name == "empty" || name == "foreign-unrelated" {
				if err != nil || calls != 2 {
					t.Fatal("absent owned graph not verified")
				}
			} else if err == nil {
				t.Fatal("unsafe absent inventory accepted")
			}
		})
	}
}

func retirementFixture(t *testing.T) (Config, string, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("NOT_RUN: actual root private metadata fixture required")
	}
	cfg, _ := kernelTarget(t)
	cfg.OwnershipDirectory = t.TempDir()
	if securePath(cfg.OwnershipDirectory, true, false) != nil {
		t.Fatal("root fixture parent must be private and non-writable to other users")
	}
	dir := filepath.Join(cfg.OwnershipDirectory, cfg.InterfaceID+".kernel")
	if os.Mkdir(dir, 0700) != nil || os.WriteFile(filepath.Join(dir, "owner.lock"), nil, 0600) != nil {
		t.Fatal("create owned marker fixture")
	}
	raw, _ := json.Marshal(cfg)
	m := marker{Version: 1, ConfigHash: fmt.Sprintf("%x", sha256.Sum256(raw)), Owner: "88888888-8888-4888-8888-888888888888", IFBIndex: 22, Ready: true}
	raw, _ = json.Marshal(m)
	if os.WriteFile(filepath.Join(dir, "owner.json"), raw, 0600) != nil {
		t.Fatal("write owned marker fixture")
	}
	return cfg, dir, "99999999-9999-4999-8999-999999999999"
}

func TestKernelRetirementPrivateMetadata(t *testing.T) {
	for _, name := range []string{"exact-replay", "active-lock", "wrong-config", "guard-denied", "foreign-change-before-rename", "inventory-changed-before-rename", "unsafe-symlink", "unknown-entry", "archive-conflict", "empty-pending"} {
		t.Run(name, func(t *testing.T) {
			cfg, dir, oldBoot := retirementFixture(t)
			original, e := os.ReadFile(filepath.Join(dir, "owner.json"))
			if e != nil {
				t.Fatal("read fixture")
			}
			archive := dir + ".retired-" + oldBoot
			checkCalls, guardCalls := 0, 0
			check := func() error {
				checkCalls++
				if name == "foreign-change-before-rename" && checkCalls == 2 {
					return ErrConflict
				}
				return nil
			}
			guard := func(context.Context) error {
				guardCalls++
				if name == "inventory-changed-before-rename" && guardCalls == 1 {
					if er := os.WriteFile(filepath.Join(dir, "unexpected-after-guard"), []byte("synthetic"), 0600); er != nil {
						t.Fatal("mutate synthetic metadata fixture")
					}
				}
				if name == "guard-denied" {
					return errors.New("synthetic secret must not escape")
				}
				return nil
			}
			switch name {
			case "active-lock":
				f, e := os.OpenFile(filepath.Join(dir, "owner.lock"), os.O_RDWR, 0)
				if e != nil || unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
					t.Fatal("hold fixture lock")
				}
				defer f.Close()
			case "wrong-config":
				cfg.Native.Index++
			case "unsafe-symlink":
				if os.Symlink("owner.json", filepath.Join(dir, "peer-0002.json")) != nil {
					t.Fatal("symlink fixture")
				}
			case "unknown-entry":
				if os.WriteFile(filepath.Join(dir, "unknown"), []byte("retained"), 0600) != nil {
					t.Fatal("unknown fixture")
				}
			case "archive-conflict":
				if os.Mkdir(archive, 0700) != nil {
					t.Fatal("archive fixture")
				}
			case "empty-pending":
				if os.WriteFile(filepath.Join(dir, ".pending-synthetic"), nil, 0600) != nil {
					t.Fatal("empty pending fixture")
				}
			}
			err := retireBootDirectory(context.Background(), cfg, oldBoot, guard, check)
			wantOK := name == "exact-replay" || name == "empty-pending"
			if !wantOK {
				want := ErrStorage
				switch name {
				case "guard-denied":
					want = ErrGuardDenied
				case "active-lock":
					want = ErrBusy
				case "foreign-change-before-rename", "archive-conflict":
					want = ErrConflict
				}
				if !errors.Is(err, want) {
					t.Fatal("unsafe retirement returned wrong fixed error", err)
				}
				if name == "foreign-change-before-rename" && (checkCalls != 2 || guardCalls != 1) {
					t.Fatal("late foreign state was not checked before rename")
				}
				if _, e := os.Lstat(dir); e != nil {
					t.Fatal("rejected source changed")
				}
				return
			}
			if err != nil || guardCalls != 2 || checkCalls != 2 {
				t.Fatal("valid private retirement rejected", err)
			}
			if _, e := os.Lstat(dir); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("source not atomically retired")
			}
			archived, e := os.ReadFile(filepath.Join(archive, "owner.json"))
			if e != nil || !bytes.Equal(archived, original) {
				t.Fatal("private evidence changed")
			}
			if info, er := os.Lstat(archive); er != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
				t.Fatal("retired evidence directory lost its private mode")
			}
			if e = retireBootDirectory(context.Background(), cfg, oldBoot, guard, check); e != nil {
				t.Fatal("exact retained archive retry rejected", e)
			}
		})
	}
}
