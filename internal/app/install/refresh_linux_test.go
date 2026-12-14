//go:build linux

package install

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestReleaseRefreshVerifiesOnlyTheLatestBinary(t *testing.T) {
	o, seed, r, release := refreshFixture(t)
	defer clear(seed[:])
	planned, err := beginReleaseRefresh(o, r, release, "7777777777777777777777777777777777777777777777777777777777777777")
	if err != nil {
		t.Fatal("fixture refresh")
	}
	after, err := completeReleaseRefresh(planned)
	if err != nil {
		t.Fatal("fixture completion")
	}
	files := upgradeVerificationFiles(after)
	if len(files) != len(o.Files) || files[productBinary].SHA256 != release.SHA256 {
		t.Fatal("verifier did not select the refreshed binary")
	}
	for _, f := range o.Files {
		if f.Path != productBinary && files[f.Path] != f {
			t.Fatal("verifier changed a nonbinary file")
		}
	}
}

func TestReleaseRefreshRootBinaryPublicationAndReplay(t *testing.T) {
	dir := installFileFixture(t)
	path := filepath.Join(dir, "owned-release")
	old, data := []byte("synthetic old ELF fixture"), []byte("synthetic replacement ELF fixture")
	if os.WriteFile(path, old, 0755) != nil || os.Chmod(path, 0755) != nil {
		t.Fatal("private binary fixture")
	}
	before := ownedFile{path, hexBytesHash(old), 0755, 0, 0}
	after := before
	after.SHA256 = hexBytesHash(data)
	ctx := context.Background()
	if got, err := verifyReleaseRefreshBinary(ctx, path, before, after, true); err != nil || got != before {
		t.Fatal("planned before bytes")
	}
	target := upgradeFile{Before: before, After: &after}
	if applyUpgradeFile(ctx, path, target, data) != nil {
		t.Fatal("real private binary CAS")
	}
	if got, err := verifyReleaseRefreshBinary(ctx, path, before, after, true); err != nil || got != after {
		t.Fatal("lost response did not accept exact after")
	}
	_, id, err := hashRegular(path, 0, 0, 0755, 4096)
	if err != nil {
		t.Fatal("published identity")
	}
	if applyUpgradeFile(ctx, path, target, data) != nil || confirmCompletedUpgradeFile(ctx, path, target) != nil {
		t.Fatal("read-only completed replay")
	}
	_, again, err := hashRegular(path, 0, 0, 0755, 4096)
	if err != nil || again != id {
		t.Fatal("replay rewrote binary")
	}
	if got, err := verifyReleaseRefreshBinary(ctx, path, before, after, false); err != nil || got != after {
		t.Fatal("completed after bytes")
	}
	if os.WriteFile(path, old, 0755) != nil {
		t.Fatal("synthetic old reversion")
	}
	if _, err := verifyReleaseRefreshBinary(ctx, path, before, after, false); err == nil {
		t.Fatal("completed proof accepted old reversion")
	}
}

func TestReleaseRefreshRootRejectsForeignBinary(t *testing.T) {
	for _, kind := range []string{"foreign", "symlink", "hardlink", "mode", "owner"} {
		t.Run(kind, func(t *testing.T) {
			dir := installFileFixture(t)
			path := filepath.Join(dir, "owned-release")
			old := []byte("synthetic owned binary")
			if os.WriteFile(path, old, 0755) != nil || os.Chmod(path, 0755) != nil {
				t.Fatal("private file fixture")
			}
			before := ownedFile{path, hexBytesHash(old), 0755, 0, 0}
			after := before
			after.SHA256 = hexBytesHash([]byte("next synthetic binary"))
			switch kind {
			case "foreign":
				if os.WriteFile(path, []byte("foreign"), 0755) != nil {
					t.Fatal("foreign fixture")
				}
			case "symlink":
				if os.Rename(path, path+".owned") != nil || os.Symlink(path+".owned", path) != nil {
					t.Fatal("symlink fixture")
				}
			case "hardlink":
				if os.Link(path, path+".other") != nil {
					t.Fatal("hardlink fixture")
				}
			case "mode":
				if os.Chmod(path, 0777) != nil {
					t.Fatal("mode fixture")
				}
			case "owner":
				if os.Chown(path, 65534, 65534) != nil {
					t.Fatal("owner fixture")
				}
			}
			if _, err := verifyReleaseRefreshBinary(context.Background(), path, before, after, true); err == nil {
				t.Fatal("foreign binary accepted")
			}
		})
	}
}

func TestReleaseRefreshRootPrivateRequest(t *testing.T) {
	dir := installFileFixture(t)
	path := filepath.Join(dir, "refresh.json")
	_, seed, r, _ := refreshFixture(t)
	defer clear(seed[:])
	if os.WriteFile(path, mustJSON(r), 0600) != nil {
		t.Fatal("private request fixture")
	}
	if got, err := LoadReleaseRefreshRequest(path); err != nil || got != r {
		t.Fatal("private request rejected")
	}
	link := filepath.Join(dir, "refresh-link.json")
	if os.Symlink(path, link) != nil {
		t.Fatal("private link fixture")
	}
	if _, err := LoadReleaseRefreshRequest(link); err == nil {
		t.Fatal("symlink request accepted")
	}
}
