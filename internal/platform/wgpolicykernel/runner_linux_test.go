//go:build linux

package wgpolicykernel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestToolProcessHelper(t *testing.T) {
	args := os.Args
	index := -1
	for n, arg := range args {
		if arg == "--kernel-helper" {
			index = n
			break
		}
	}
	if index < 0 {
		return
	}
	mode := args[index+1]
	switch mode {
	case "touch":
		if os.WriteFile(args[index+2], []byte("synthetic"), 0600) != nil {
			os.Exit(2)
		}
	case "stdout":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("x"), (64<<20)+1))
	case "stderr":
		_, _ = os.Stderr.Write(bytes.Repeat([]byte("x"), 4097))
	case "timeout":
		time.Sleep(4 * time.Second)
	case "ok":
		_, _ = os.Stdout.Write([]byte("ok"))
	default:
		os.Exit(2)
	}
	os.Exit(0)
}
func TestKernelRunnerGuardCapsTimeoutAndNoErrorLeak(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("ROOT-owned executable qualification requires Linux ROOT fixture")
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}

	dir, e := os.MkdirTemp("/run", "apadana-tool-test-")
	if e != nil {
		t.Fatal("private ROOT executable directory")
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	source, e := os.Open(exe)
	if e != nil {
		t.Fatal("open helper executable")
	}
	defer source.Close()
	exe = filepath.Join(dir, "helper")
	dest, e := os.OpenFile(exe, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if e != nil {
		t.Fatal("stage helper executable")
	}
	_, copyErr := io.Copy(dest, source)
	closeErr := dest.Close()
	if copyErr != nil || closeErr != nil {
		t.Fatal("copy helper executable")
	}
	old := toolPaths["nft"]
	toolPaths["nft"] = exe
	t.Cleanup(func() { toolPaths["nft"] = old })
	for _, v := range []struct {
		mode string
		want error
	}{{"stdout", ErrOutputLimit}, {"stderr", ErrOutputLimit}, {"timeout", ErrTimeout}, {"ok", nil}} {
		t.Run(v.mode, func(t *testing.T) {
			raw, e := runTool(context.Background(), execRequest{tool: "nft", args: []string{"-test.run=^TestToolProcessHelper$", "--", "--kernel-helper", v.mode}}, nil)
			if !errors.Is(e, v.want) {
				t.Fatal("runner boundary failed", e)
			}
			if e != nil && raw != nil {
				t.Fatal("partial raw output escaped")
			}
			if e == nil && string(raw) != "ok" {
				t.Fatal("helper output wrong")
			}
		})
	}
	t.Run("revoked-after-prepare", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "must-not-exist")
		revoked := false
		r := execRequest{tool: "nft", args: []string{"-test.run=^TestToolProcessHelper$", "--", "--kernel-helper", "touch", path}, mutation: true, prepare: func() ([]byte, error) { revoked = true; return nil, nil }}
		_, e := runTool(context.Background(), r, func(context.Context) error {
			if revoked {
				return errors.New("SYNTHETIC-TOKEN-DETAIL")
			}
			return nil
		})
		if e != ErrGuardDenied || strings.Contains(e.Error(), "SYNTHETIC") {
			t.Fatal("revoked guard not fixed error")
		}
		if _, e = os.Stat(path); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("child started before guard")
		}
	})
}

func TestKernelPrivateMarkerRejectsMalformedAndUnsafeFiles(t *testing.T) {
	for _, raw := range []string{`{"version":1,"version":1}`, `{"version":1,"ConfigHash":"a","Owner":"b","IFBIndex":0,"Ready":false,"unknown":1}`, `{"Version":1,"ConfigHash":"a","Owner":"b","IFBIndex":0,"Ready":false}`} {
		var m marker
		if strictJSON([]byte(raw), &m) == nil {
			t.Fatal("ambiguous marker accepted")
		}
	}

	var valid marker
	if strictJSON([]byte(`{"version":1,"ConfigHash":"a","Owner":"b","IFBIndex":0,"Ready":false}`), &valid) != nil || valid.Version != 1 || valid.ConfigHash != "a" || valid.Owner != "b" || valid.IFBIndex != 0 || valid.Ready {
		t.Fatal("canonical marker shape rejected or changed")
	}
	if os.Geteuid() != 0 {
		t.Skip("root-owned private marker fixture requires Linux root")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "state")
	if os.WriteFile(path, []byte(`{}`), 0600) != nil {
		t.Fatal("fixture")
	}
	if _, e := readPrivate(path, 10); e != nil {
		t.Fatal("safe synthetic file rejected", e)
	}
	if os.Chmod(path, 0644) != nil {
		t.Fatal("chmod")
	}
	if _, e := readPrivate(path, 10); e != ErrStorage {
		t.Fatal("public marker accepted")
	}
	if os.Chmod(path, 0600) != nil {
		t.Fatal("chmod")
	}
	link := filepath.Join(dir, "link")
	if os.Symlink(path, link) != nil {
		t.Fatal("symlink fixture")
	}
	if _, e := readPrivate(link, 10); e != ErrStorage {
		t.Fatal("symlink marker accepted")
	}
}
