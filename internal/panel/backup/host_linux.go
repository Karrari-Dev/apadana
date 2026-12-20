//go:build linux

package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func ServeQueue(ctx context.Context, journal string, uid, gid uint32) {
	if ctx == nil || journal == "" || uid == 0 || gid == 0 {
		return
	}
	go serve(ctx, journal, int(gid))
}

func serve(ctx context.Context, journal string, gid int) {
	runtimeDir := filepath.Join(filepath.Dir(journal), "api")
	old := filepath.Join(journal, "backup-out")
	if entries, err := os.ReadDir(old); err == nil && len(entries) == 0 {
		_ = os.Remove(old)
	}
	_ = withGroup(gid, func() error {
		if err := ensureOut(OutputDir(runtimeDir), gid); err != nil {
			return err
		}
		return ensureWork(runtimeDir)
	})
	recoverRestore(ctx, runtimeDir, gid)
	<-ctx.Done()
}

func RunCommand(journal string, uid, gid int, body string) {
	op, job, source, archive, ok := ParseCommand(body)
	if !ok || uid == 0 || gid == 0 || journal == "" {
		return
	}
	if op == "restart" {
		_ = restartRestoredServices(job)
		return
	}
	runtimeDir := filepath.Join(filepath.Dir(journal), "api")
	token := "invalid"
	_ = withGroup(gid, func() error {
		if err := ensureOut(OutputDir(runtimeDir), gid); err != nil || ensureWork(runtimeDir) != nil {
			token = "failed"
			return writeToken(runtimeDir, job, token, uid, gid)
		}
		switch op {
		case "create":
			token = createArchive(context.Background(), runtimeDir, job, uid, gid)
		case "restore":
			token = restoreArchive(context.Background(), runtimeDir, job, archive, source, uid, gid)
		case "commit":
			token = finishRestore(runtimeDir, job)
		case "rollback":
			token = undoRestore(context.Background(), runtimeDir, job, gid)
		}
		return writeToken(runtimeDir, job, token, uid, gid)
	})
	_ = Retain(OutputDir(runtimeDir), time.Now())
}

var startJob = func(unit string, argv []string) error {
	args := append([]string{"--unit=" + unit, "--collect", "--quiet", "-p", "ProtectSystem=no", "-p", "ProtectHome=no"}, argv...)
	out, err := exec.Command("/usr/bin/systemd-run", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(tail(out, 512))))
	}
	return nil
}

func Dispatch(journal string, uid, gid int, body string) {
	op, job, _, _, ok := ParseCommand(body)
	if !ok || uid <= 0 || gid <= 0 || !filepath.IsAbs(journal) {
		return
	}
	bin, err := os.Executable()
	if err == nil {
		err = startJob("apadana-backup-"+op+"-"+job, []string{bin, "backup-job", "--journal", journal, "--uid", strconv.Itoa(uid), "--gid", strconv.Itoa(gid), "--command", body})
	}
	if err == nil {
		return
	}
	log.Printf("backup %s %s: start job: %v", op, job, err)
	runtimeDir := filepath.Join(filepath.Dir(journal), "api")
	_ = withGroup(gid, func() error { return writeToken(runtimeDir, job, "failed", uid, gid) })
}

func tail(b []byte, n int) []byte {
	if len(b) > n {
		return b[len(b)-n:]
	}
	return b
}

func firstError(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if i := strings.Index(line, "ERROR:"); i >= 0 {
			line = strings.TrimSpace(line[i:])
			if len(line) > 160 {
				line = line[:160]
			}
			return line
		}
	}
	return ""
}

func jobFailed(op, job, step string, err error, token string) string {
	log.Printf("backup %s %s: %s: %v", op, job, step, err)
	return token
}

func withGroup(gid int, fn func() error) error {
	if gid <= 0 {
		return ErrFailed
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	prev, err := unix.SetfsgidRetGid(gid)
	if err != nil {
		return err
	}
	defer func() { _, _ = unix.SetfsgidRetGid(prev) }()
	return fn()
}

func ensureOut(path string, gid int) error {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	if info, err := os.Lstat(path); err == nil {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || int(stat.Gid) != gid {
			entries, readErr := os.ReadDir(path)
			if readErr != nil || len(entries) != 0 {
				return ErrFailed
			}
			if err := os.RemoveAll(path); err != nil {
				return err
			}
		}
	}
	if err := os.MkdirAll(path, 0o1730); err != nil {
		return err
	}
	if err := os.Chmod(path, os.ModeSticky|0o730); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Gid) != gid {
		return ErrFailed
	}
	return os.Chmod(filepath.Dir(path), 0o2750)
}

func ensureWork(runtimeDir string) error {
	work := workDir(runtimeDir)
	if err := os.MkdirAll(work, 0o700); err != nil {
		return err
	}
	return os.Chmod(work, 0o700)
}

func workDir(runtimeDir string) string {
	return filepath.Join(filepath.Dir(runtimeDir), "local-node", "backup-work")
}

func recoverRestore(ctx context.Context, runtimeDir string, gid int) {
	marker := filepath.Join(workDir(runtimeDir), "restore-open")
	id, err := os.ReadFile(marker)
	if err != nil {
		return
	}
	name := strings.TrimSpace(string(id))
	snap := filepath.Join(workDir(runtimeDir), name+".snapshot.sql.gz")
	ident := identitySnapshotPath(runtimeDir, name)
	_ = revertIdentity(ident, "/")
	if _, err := os.Stat(snap); err == nil {
		_ = psqlGzip(ctx, snap, "apadana", cred(gid))
	}
	_ = os.Remove(marker)
	_ = os.Remove(snap)
	_ = os.Remove(ident)
	_ = os.RemoveAll(filepath.Join(workDir(runtimeDir), name+".ssl"))
	_ = os.RemoveAll(filepath.Join(OutputDir(runtimeDir), name+".ssl"))
}

func createArchive(ctx context.Context, runtimeDir, id string, uid, gid int) string {
	stage, err := os.MkdirTemp(workDir(runtimeDir), "stage-")
	if err != nil {
		return jobFailed("create", id, "stage", err, "failed")
	}
	defer os.RemoveAll(stage)
	if err := dumpDatabase(ctx, filepath.Join(stage, "database.sql.gz"), gid); err != nil {
		return jobFailed("create", id, "database dump", err, "failed")
	}
	if err := packIdentity(filepath.Join(stage, "vpn-identity.tar.gz"), uid, gid); err != nil {
		return jobFailed("create", id, "identity files", err, "failed")
	}
	env := "APADANA_DATABASE_NAME=apadana\nAPADANA_DATABASE_USER=apadana\n"
	if err := os.WriteFile(filepath.Join(stage, "apadana.env"), []byte(env), 0o600); err != nil {
		return jobFailed("create", id, "env file", err, "failed")
	}
	manifest, _ := json.Marshal(map[string]string{"created_utc": time.Now().UTC().Format(time.RFC3339), "api_version": "go"})
	if err := os.WriteFile(filepath.Join(stage, "manifest.json"), append(manifest, '\n'), 0o600); err != nil {
		return jobFailed("create", id, "manifest", err, "failed")
	}
	if err := WriteSums(stage); err != nil {
		return jobFailed("create", id, "checksums", err, "failed")
	}
	if err := VerifyDir(stage); err != nil {
		return jobFailed("create", id, "checksum verify", err, "failed")
	}
	packed := filepath.Join(workDir(runtimeDir), id+".tar.gz")
	final := filepath.Join(OutputDir(runtimeDir), id+".tar.gz")
	if err := PackDir(stage, packed); err != nil {
		_ = os.Remove(packed)
		return jobFailed("create", id, "pack archive", err, "failed")
	}
	if err := givePanel(packed, final, uid, gid); err != nil {
		_ = os.Remove(packed)
		_ = os.Remove(final)
		return jobFailed("create", id, "publish archive", err, "failed")
	}
	_ = os.Remove(packed)
	log.Printf("backup create %s: ok", id)
	return "ok"
}

func restoreArchive(ctx context.Context, runtimeDir, job, archiveID, source string, uid, gid int) string {
	var src string
	switch source {
	case "upload":
		src = filepath.Join(QueueDir(runtimeDir), archiveID+".upload.tar.gz")
	case "stored":
		src = filepath.Join(OutputDir(runtimeDir), archiveID+".tar.gz")
	default:
		return "invalid"
	}
	stage, err := os.MkdirTemp(workDir(runtimeDir), "restore-")
	if err != nil {
		return jobFailed("restore", job, "stage", err, "failed")
	}
	defer os.RemoveAll(stage)
	archive := filepath.Join(stage, "archive.tar.gz")
	if err := pullPanel(src, archive, uid, gid); err != nil {
		return jobFailed("restore", job, "read archive", err, "invalid")
	}
	f, err := os.Open(archive)
	if err != nil {
		return "invalid"
	}
	err = SafeExtract(f, stage, MaxExtractBytes)
	_ = f.Close()
	if err == nil {
		err = VerifyDir(stage)
	}
	if err != nil {
		return jobFailed("restore", job, "extract and verify", err, "invalid")
	}
	if err := preflightIdentity(filepath.Join(stage, "vpn-identity.tar.gz")); err != nil {
		if err == ErrArchive {
			return jobFailed("restore", job, "identity preflight", err, "invalid")
		}
		return jobFailed("restore", job, "identity preflight", err, "failed")
	}
	snap := filepath.Join(workDir(runtimeDir), job+".snapshot.sql.gz")
	if err := dumpDatabase(ctx, snap, gid); err != nil {
		return jobFailed("restore", job, "database snapshot", err, "failed")
	}
	ident := identitySnapshotPath(runtimeDir, job)
	if err := captureIdentity(filepath.Join(stage, "vpn-identity.tar.gz"), "/", ident); err != nil {
		_ = os.Remove(snap)
		if err == ErrArchive {
			return jobFailed("restore", job, "identity snapshot", err, "invalid")
		}
		return jobFailed("restore", job, "identity snapshot", err, "failed")
	}
	marker := filepath.Join(workDir(runtimeDir), "restore-open")
	if err := os.WriteFile(marker, []byte(job), 0o600); err != nil {
		_ = os.Remove(ident)
		return jobFailed("restore", job, "marker", err, "failed")
	}
	if err := psqlGzip(ctx, filepath.Join(stage, "database.sql.gz"), "apadana", cred(gid)); err != nil {
		_ = psqlGzip(ctx, snap, "apadana", cred(gid))
		_ = os.Remove(marker)
		_ = os.Remove(snap)
		_ = os.Remove(ident)
		return jobFailed("restore", job, "database load", err, "failed")
	}
	sslWork := filepath.Join(workDir(runtimeDir), job+".ssl")
	sslPub := filepath.Join(OutputDir(runtimeDir), job+".ssl")
	_ = os.RemoveAll(sslWork)
	_ = os.RemoveAll(sslPub)
	if err := installIdentity(filepath.Join(stage, "vpn-identity.tar.gz"), uid, gid, sslWork); err != nil {
		log.Printf("backup restore %s: identity install: %v", job, err)
		_ = revertIdentity(ident, "/")
		_ = os.Remove(ident)
		_ = psqlGzip(ctx, snap, "apadana", cred(gid))
		_ = os.Remove(marker)
		_ = os.Remove(snap)
		_ = os.RemoveAll(sslWork)
		_ = os.RemoveAll(sslPub)
		return "failed"
	}
	if _, err := os.Lstat(sslWork); err == nil {
		if err := publishSSL(sslWork, sslPub, uid, gid); err != nil {
			log.Printf("backup restore %s: ssl publish: %v", job, err)
			_ = revertIdentity(ident, "/")
			_ = os.Remove(ident)
			_ = psqlGzip(ctx, snap, "apadana", cred(gid))
			_ = os.Remove(marker)
			_ = os.Remove(snap)
			_ = os.RemoveAll(sslWork)
			_ = os.RemoveAll(sslPub)
			return "failed"
		}
		_ = os.RemoveAll(sslWork)
		return "ssl"
	}
	_ = os.Remove(marker)
	_ = os.Remove(snap)
	_ = os.Remove(ident)
	log.Printf("backup restore %s: ok", job)
	return "ok"
}

func finishRestore(runtimeDir, job string) string {
	_ = os.Remove(filepath.Join(workDir(runtimeDir), "restore-open"))
	_ = os.Remove(filepath.Join(workDir(runtimeDir), job+".snapshot.sql.gz"))
	_ = os.Remove(identitySnapshotPath(runtimeDir, job))
	_ = os.RemoveAll(filepath.Join(workDir(runtimeDir), job+".ssl"))
	_ = os.RemoveAll(filepath.Join(OutputDir(runtimeDir), job+".ssl"))
	return "ok"
}

func undoRestore(ctx context.Context, runtimeDir, job string, gid int) string {
	snap := filepath.Join(workDir(runtimeDir), job+".snapshot.sql.gz")
	ident := identitySnapshotPath(runtimeDir, job)
	if err := revertIdentity(ident, "/"); err != nil {
		return "failed"
	}
	if err := psqlGzip(ctx, snap, "apadana", cred(gid)); err != nil {
		return "failed"
	}
	_ = os.Remove(filepath.Join(workDir(runtimeDir), "restore-open"))
	_ = os.Remove(snap)
	_ = os.Remove(ident)
	_ = os.RemoveAll(filepath.Join(workDir(runtimeDir), job+".ssl"))
	_ = os.RemoveAll(filepath.Join(OutputDir(runtimeDir), job+".ssl"))
	return "ok"
}

func givePanel(src, dst string, uid, gid int) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	cmd := exec.Command("/bin/sh", "-c", `umask 077; cat > "$1.part" && mv -f "$1.part" "$1" || { rm -f "$1.part"; exit 1; }`, "give", dst)
	cmd.Stdin = in
	cmd.Stderr = io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}}}
	return cmd.Run()
}

var publishPanelFile = givePanel

func publishSSL(src, dst string, uid, gid int) error {
	if err := os.MkdirAll(dst, 0o1730); err != nil {
		return err
	}
	if err := os.Chmod(dst, os.ModeSticky|0o730); err != nil {
		return err
	}
	err := filepath.Walk(src, func(name string, info os.FileInfo, err error) error {
		if err != nil {
			return ErrFailed
		}
		rel, err := filepath.Rel(src, name)
		if err != nil || rel == "." {
			return err
		}
		dest := filepath.Join(dst, rel)
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(name)
			if err != nil || !validSSLSymlink("var/lib/apadana/api/ssl/"+filepath.ToSlash(rel), target) {
				return ErrArchive
			}
			if err := os.MkdirAll(filepath.Dir(dest), 0o1730); err != nil {
				return ErrFailed
			}
			_ = os.Remove(dest)
			if err := os.Symlink(target, dest); err != nil {
				return ErrFailed
			}
			if err := lchownPath(dest, uid, gid); err != nil {
				_ = os.Remove(dest)
				return ErrFailed
			}
			return nil
		}
		if info.IsDir() {
			if err := os.MkdirAll(dest, 0o1730); err != nil {
				return ErrFailed
			}
			return os.Chmod(dest, os.ModeSticky|0o730)
		}
		if !info.Mode().IsRegular() {
			return ErrArchive
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o1730); err != nil {
			return ErrFailed
		}
		return publishPanelFile(name, dest, uid, gid)
	})
	if err != nil {
		return err
	}
	return filepath.Walk(dst, func(name string, info os.FileInfo, err error) error {
		if err != nil || !info.IsDir() {
			return err
		}
		return os.Chmod(name, 0o750)
	})
}

func pullPanel(src, dst string, uid, gid int) error {
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	cmd := exec.Command("/bin/cat", "--", src)
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}}}
	err = cmd.Run()
	cerr := out.Close()
	if err != nil || cerr != nil {
		_ = os.Remove(dst)
		return ErrFailed
	}
	return nil
}

func packIdentity(target string, uid, gid int) error {
	f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	found := false
	for _, root := range identityRoots {
		var ok bool
		var err error
		if root == "var/lib/apadana/api/ssl" {
			ok, err = addSSL(tw, uid, gid)
		} else {
			ok, err = addIdentity(tw, root)
		}
		if err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			_ = os.Remove(target)
			return err
		}
		found = found || ok
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		_ = f.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if !found {
		return os.Remove(target)
	}
	return nil
}

func addSSL(tw *tar.Writer, uid, gid int) (bool, error) {
	cmd := exec.Command("/bin/sh", "-c", `if [ ! -d /var/lib/apadana/api/ssl ]; then exit 3; fi; /usr/bin/tar -cf - -C /var/lib/apadana/api/ssl .`)
	cmd.Stderr = io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}}}
	out, err := cmd.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 3 {
			return false, nil
		}
		return false, ErrFailed
	}
	if len(out) > 64<<20 {
		return false, ErrFailed
	}
	return addSSLTar(tw, out)
}

func addSSLTar(tw *tar.Writer, out []byte) (bool, error) {
	tr := tar.NewReader(bytes.NewReader(out))
	found := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return found, nil
		}
		if err != nil {
			return false, ErrFailed
		}
		switch hdr.Typeflag {
		case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			continue
		case tar.TypeLink:
			return false, ErrFailed
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		if name == "" || name == "." {
			continue
		}
		rel, ok := safeRel(name)
		if !ok {
			return false, ErrFailed
		}
		full := "var/lib/apadana/api/ssl/" + rel
		if !AllowedIdentity(full) {
			return false, ErrFailed
		}
		if hdr.Typeflag == tar.TypeSymlink {
			if !validSSLSymlink(full, hdr.Linkname) {
				return false, ErrFailed
			}
			if err := tw.WriteHeader(&tar.Header{Name: full, Typeflag: tar.TypeSymlink, Linkname: hdr.Linkname, Mode: 0o777, ModTime: time.Unix(0, 0), Format: tar.FormatPAX}); err != nil {
				return false, ErrFailed
			}
			found = true
			continue
		}
		if hdr.Typeflag == tar.TypeDir {
			if err := tw.WriteHeader(&tar.Header{Name: full + "/", Typeflag: tar.TypeDir, Mode: int64(restoreMode(full, os.FileMode(hdr.Mode), true)), ModTime: time.Unix(0, 0), Format: tar.FormatPAX}); err != nil {
				return false, ErrFailed
			}
			continue
		}
		if hdr.Typeflag != 0 && hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return false, ErrFailed
		}
		if isTransientIdentity(full) {
			continue
		}
		if hdr.Size < 0 || hdr.Size > 64<<20 {
			return false, ErrFailed
		}
		body := make([]byte, hdr.Size)
		if _, err := io.ReadFull(tr, body); err != nil {
			return false, ErrFailed
		}
		if err := tw.WriteHeader(&tar.Header{Name: full, Mode: int64(restoreMode(full, os.FileMode(hdr.Mode), false)), Size: hdr.Size, ModTime: time.Unix(0, 0), Format: tar.FormatPAX}); err != nil || writeAll(tw, body) != nil {
			return false, ErrFailed
		}
		found = true
	}
}

func addIdentity(tw *tar.Writer, root string) (bool, error) {
	abs := "/" + root
	info, err := os.Lstat(abs)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat %s: %w", abs, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("symlink %s: %w", abs, ErrFailed)
	}
	found := false
	walk := func(name string, info os.FileInfo, err error) error {
		if err != nil {
			return fmt.Errorf("walk %s: %w", name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink %s: %w", name, ErrFailed)
		}
		rel := strings.TrimPrefix(name, "/")
		if outputTree(rel) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !AllowedIdentity(rel) {
			return nil
		}
		if info.IsDir() {
			hdr := &tar.Header{Name: rel + "/", Typeflag: tar.TypeDir, Mode: int64(restoreMode(rel, info.Mode(), true)), ModTime: time.Unix(0, 0), Format: tar.FormatPAX}
			return tw.WriteHeader(hdr)
		}
		if !info.Mode().IsRegular() || isTransientIdentity(rel) {
			return nil
		}
		if info.Size() < 0 || info.Size() > 64<<20 {
			return fmt.Errorf("size %s: %w", name, ErrFailed)
		}
		body, err := os.ReadFile(name)
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		hdr := &tar.Header{Name: rel, Mode: int64(restoreMode(rel, info.Mode(), false)), Size: int64(len(body)), ModTime: time.Unix(0, 0), Format: tar.FormatPAX}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(body); err != nil {
			return err
		}
		found = true
		return nil
	}
	if !info.IsDir() {
		if err := walk(abs, info, nil); err != nil {
			return false, err
		}
		return found, nil
	}
	if err := filepath.Walk(abs, walk); err != nil {
		return false, err
	}
	return found, nil
}

func installIdentity(archive string, uid, gid int, sslStage string) error {
	info, err := os.Lstat(archive)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return ErrArchive
	}
	prev, err := unix.SetfsgidRetGid(0)
	if err != nil {
		return ErrFailed
	}
	defer func() { _, _ = unix.SetfsgidRetGid(prev) }()
	hasOpenVPNMain, hasOpenVPNTCP := false, false
	err = readIdentity(archive, func(rel string, hdr *tar.Header, body []byte) error {
		if rel == "var/lib/apadana/openvpn/server.conf" {
			hasOpenVPNMain = true
		}
		if rel == "var/lib/apadana/openvpn/server-tcp.conf" {
			hasOpenVPNTCP = true
		}
		if outputTree(rel) || (hdr.Typeflag != tar.TypeDir && isTransientIdentity(rel)) {
			return nil
		}
		mode := restoreMode(rel, os.FileMode(hdr.Mode), hdr.Typeflag == tar.TypeDir)
		if strings.HasPrefix(rel, "var/lib/apadana/api/ssl") {
			return stageMember(sslStage, rel, hdr, body)
		}
		dest := "/" + rel
		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(dest, mode); err != nil {
				return ErrFailed
			}
			if err := os.Chmod(dest, mode); err != nil {
				got, statErr := os.Lstat(dest)
				if statErr != nil || !got.IsDir() || got.Mode().Perm() != mode.Perm() {
					return ErrFailed
				}
			}
			return assignRestoreOwner(dest, rel, uid, gid)
		}
		if destInfo, err := os.Lstat(dest); err == nil && destInfo.Mode()&os.ModeSymlink != 0 {
			return ErrArchive
		} else if err == nil && destInfo.Mode().IsRegular() {
			if cur, rerr := os.ReadFile(dest); rerr == nil {
				body = adaptHostConfig(rel, body, cur)
				if destInfo.Mode().Perm() == mode.Perm() && bytes.Equal(cur, body) {
					return assignRestoreOwner(dest, rel, uid, gid)
				}
			}
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
			return ErrFailed
		}
		tmp := dest + ".incoming"
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return ErrFailed
		}
		_, werr := out.Write(body)
		cerr := out.Close()
		if werr != nil || cerr != nil {
			_ = os.Remove(tmp)
			return ErrFailed
		}
		if err := os.Chmod(tmp, mode); err != nil {
			_ = os.Remove(tmp)
			return ErrFailed
		}
		if err := os.Rename(tmp, dest); err != nil {
			_ = os.Remove(tmp)
			return ErrFailed
		}
		return assignRestoreOwner(dest, rel, uid, gid)
	})
	if err != nil {
		return err
	}
	for _, stale := range staleOpenVPNTCPFiles(hasOpenVPNMain, hasOpenVPNTCP) {
		_ = os.Remove(stale)
	}
	if SyncRestoredOwnership != nil {
		if err := SyncRestoredOwnership(uid, gid, []string{
			"/etc/apadana/local-node.json",
			"/etc/apadana/network.json",
			"/etc/apadana/panel-api.json",
		}); err != nil {
			log.Printf("backup restore ownership sync: %v", err)
		}
	}
	return nil
}

func assignRestoreOwner(dest, rel string, uid, gid int) error {
	if !strings.HasPrefix(rel, "etc/apadana") && !strings.HasPrefix(rel, "var/lib/apadana/install") {
		return nil
	}
	owner, group := 0, 0
	if panelOwnedConfig(rel) {
		owner, group = uid, gid
	}
	if err := os.Chown(dest, owner, group); err != nil {
		return ErrFailed
	}
	return nil
}

func panelOwnedConfig(rel string) bool {
	switch filepath.Base(rel) {
	case "panel-api.json", "protocol-keyring.json", "tls-certificate.pem", "tls-private.key", "issuer-ca.pem":
		return strings.HasPrefix(rel, "etc/apadana/")
	default:
		return false
	}
}

func preflightIdentity(archive string) error {
	info, err := os.Lstat(archive)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return ErrArchive
	}
	return readIdentity(archive, func(rel string, hdr *tar.Header, body []byte) error {
		if outputTree(rel) || strings.HasPrefix(rel, "var/lib/apadana/api/ssl") || (hdr.Typeflag != tar.TypeDir && isTransientIdentity(rel)) {
			return nil
		}
		dest := "/" + rel
		mode := restoreMode(rel, os.FileMode(hdr.Mode), hdr.Typeflag == tar.TypeDir)
		got, err := os.Lstat(dest)
		if err == nil && got.Mode()&os.ModeSymlink != 0 {
			return ErrArchive
		}
		if hdr.Typeflag == tar.TypeDir {
			if os.IsNotExist(err) {
				return probeParent(filepath.Dir(dest))
			}
			if err != nil || !got.IsDir() {
				return ErrFailed
			}
			if got.Mode().Perm() == mode.Perm() {
				return nil
			}
			return probeCreate(dest)
		}
		if err == nil && got.Mode().IsRegular() && got.Mode().Perm() == mode.Perm() {
			cur, rerr := os.ReadFile(dest)
			if rerr == nil && bytes.Equal(cur, body) {
				return nil
			}
		}
		if os.IsNotExist(err) {
			return probeParent(filepath.Dir(dest))
		}
		if err != nil || !got.Mode().IsRegular() {
			return ErrFailed
		}
		return probeCreate(filepath.Dir(dest))
	})
}

func probeParent(dir string) error {
	if dir == "" || dir == string(filepath.Separator) {
		return ErrFailed
	}
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		if err = os.MkdirAll(dir, 0o755); err != nil {
			return ErrFailed
		}
	}
	return probeCreate(dir)
}

func probeCreate(dir string) error {
	probe := filepath.Join(dir, ".apadana-restore-probe")
	out, err := os.OpenFile(probe, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return ErrFailed
	}
	_ = out.Close()
	if err := os.Remove(probe); err != nil {
		return ErrFailed
	}
	return nil
}

func readIdentity(archive string, visit func(rel string, hdr *tar.Header, body []byte) error) error {
	f, err := os.Open(archive)
	if err != nil {
		return ErrArchive
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return ErrArchive
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return ErrArchive
		}
		switch hdr.Typeflag {
		case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			continue
		case tar.TypeLink:
			return ErrArchive
		}
		name := strings.TrimSuffix(hdr.Name, "/")
		rel, ok := safeRel(name)
		if !ok || !AllowedIdentity(rel) {
			if hdr.Typeflag == tar.TypeSymlink {
				return ErrArchive
			}
			continue
		}
		if hdr.Typeflag == tar.TypeSymlink {
			if !validSSLSymlink(rel, hdr.Linkname) {
				return ErrArchive
			}
			if err := visit(rel, hdr, nil); err != nil {
				return err
			}
			continue
		}
		var body []byte
		if hdr.Typeflag == tar.TypeDir {
			if err := visit(rel, hdr, nil); err != nil {
				return err
			}
			continue
		}
		if hdr.Typeflag != 0 && hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return ErrArchive
		}
		if hdr.Size < 0 || hdr.Size > 64<<20 {
			return ErrArchive
		}
		body = make([]byte, hdr.Size)
		if _, err := io.ReadFull(tr, body); err != nil {
			return ErrArchive
		}
		if err := visit(rel, hdr, body); err != nil {
			return err
		}
	}
}

func stageMember(stage, rel string, hdr *tar.Header, body []byte) error {
	if stage == "" {
		return nil
	}
	suffix := strings.TrimPrefix(strings.TrimPrefix(rel, "var/lib/apadana/api/ssl"), "/")
	dest := stage
	if suffix != "" {
		dest = filepath.Join(stage, filepath.FromSlash(suffix))
	}
	if hdr.Typeflag == tar.TypeSymlink {
		if !validSSLSymlink(rel, hdr.Linkname) {
			return ErrArchive
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return ErrFailed
		}
		_ = os.Remove(dest)
		if err := os.Symlink(hdr.Linkname, dest); err != nil {
			return ErrFailed
		}
		return nil
	}
	if hdr.Typeflag == tar.TypeDir {
		if err := os.MkdirAll(dest, 0o700); err != nil {
			return ErrFailed
		}
		return os.Chmod(dest, 0o700)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return ErrFailed
	}
	if err := os.WriteFile(dest, body, 0o600); err != nil {
		return ErrFailed
	}
	return os.Chmod(dest, 0o600)
}

var sslLiveRoot = "/var/lib/apadana/api/ssl"

var sslTreeOwner = func() (int, int, bool) {
	if os.Geteuid() != 0 {
		return 0, 0, false
	}
	info, err := os.Stat("/var/lib/apadana/api")
	if err != nil {
		return 0, 0, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(stat.Uid), int(stat.Gid), true
}

var chownPath = os.Chown
var lchownPath = os.Lchown

func ApplySSL(stage string) error {
	info, err := os.Lstat(stage)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrFailed
	}
	root := sslLiveRoot
	if err := os.MkdirAll(root, 0o700); err != nil {
		return ErrFailed
	}
	if err := filepath.Walk(stage, func(name string, info os.FileInfo, err error) error {
		if err != nil {
			return ErrFailed
		}
		rel, err := filepath.Rel(stage, name)
		if err != nil || rel == "." {
			return err
		}
		dest := filepath.Join(root, rel)
		if !inside(root, dest) {
			return ErrArchive
		}
		fullRel := "var/lib/apadana/api/ssl/" + filepath.ToSlash(rel)
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(name)
			if err != nil || !validSSLSymlink(fullRel, target) {
				return ErrArchive
			}
			if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
				return ErrFailed
			}
			tmp := dest + ".incoming"
			_ = os.Remove(tmp)
			if err := os.Symlink(target, tmp); err != nil {
				return ErrFailed
			}
			if err := os.Rename(tmp, dest); err != nil {
				_ = os.Remove(tmp)
				return ErrFailed
			}
			return nil
		}
		mode := ModeFor(fullRel, info.IsDir())
		if info.IsDir() {
			if err := os.MkdirAll(dest, mode); err != nil {
				return ErrFailed
			}
			if err := os.Chmod(dest, mode); err != nil {
				got, statErr := os.Lstat(dest)
				if statErr != nil || !got.IsDir() {
					return ErrFailed
				}
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return ErrArchive
		}
		body, err := os.ReadFile(name)
		if err != nil {
			return ErrFailed
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return ErrFailed
		}
		tmp := dest + ".incoming"
		if err := os.WriteFile(tmp, body, mode); err != nil {
			return ErrFailed
		}
		if err := os.Chmod(tmp, mode); err != nil {
			_ = os.Remove(tmp)
			return ErrFailed
		}
		if err := os.Rename(tmp, dest); err != nil {
			_ = os.Remove(tmp)
			return ErrFailed
		}
		return nil
	}); err != nil {
		return err
	}
	return handOffSSL(root)
}

func handOffSSL(dir string) error {
	uid, gid, ok := sslTreeOwner()
	if !ok {
		return nil
	}
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return ErrFailed
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if err = lchownPath(path, uid, gid); err != nil {
				return ErrFailed
			}
			return nil
		}
		if err = chownPath(path, uid, gid); err != nil {
			return ErrFailed
		}
		if info.IsDir() {
			return os.Chmod(path, 0o700)
		}
		switch filepath.Base(path) {
		case "fullchain.pem":
			return os.Chmod(path, 0o644)
		case "privkey.pem":
			return os.Chmod(path, 0o640)
		}
		return nil
	})
	if err != nil {
		return err
	}
	current := dir
	for strings.HasPrefix(current, sslLiveRoot) {
		if err = chownPath(current, uid, gid); err != nil {
			return ErrFailed
		}
		if current != sslLiveRoot {
			if err = os.Chmod(current, 0o700); err != nil {
				return ErrFailed
			}
		}
		next := filepath.Dir(current)
		if next == current {
			break
		}
		current = next
	}
	return nil
}

func dumpDatabase(ctx context.Context, dest string, gid int) error {
	bin := postgresBin("pg_dump")
	if bin == "" {
		return fmt.Errorf("pg_dump path: %w", ErrFailed)
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	cmd := exec.CommandContext(ctx, bin, "-h", "/run/apadana/postgresql", "-U", "postgres", "-d", "apadana", "--no-owner", "--clean", "--if-exists")
	var stderr bytes.Buffer
	cmd.Stdout = gz
	cmd.Stderr = &stderr
	cmd.SysProcAttr = cred(gid)
	err = cmd.Run()
	if err != nil {
		err = fmt.Errorf("pg_dump: %w: %s", err, strings.TrimSpace(string(tail(stderr.Bytes(), 512))))
	} else {
		_, err = io.WriteString(gz, CloseOpenJobsSQL)
	}
	cerr := gz.Close()
	ferr := f.Close()
	if err == nil {
		err = cerr
	}
	if err == nil {
		err = ferr
	}
	if err != nil {
		_ = os.Remove(dest)
		return err
	}
	return nil
}

func psqlGzip(ctx context.Context, path, database string, attr *syscall.SysProcAttr) error {
	bin := postgresBin("psql")
	if bin == "" || attr == nil {
		return ErrFailed
	}
	f, err := os.Open(path)
	if err != nil {
		return ErrFailed
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return ErrFailed
	}
	defer gz.Close()
	cmd := exec.CommandContext(ctx, bin, "-h", "/run/apadana/postgresql", "-U", "postgres", "-d", database, "-v", "ON_ERROR_STOP=1", "-1", "-q")
	var stderr bytes.Buffer
	cmd.Stdin = restoreInput(gz)
	cmd.Stdout = io.Discard
	cmd.Stderr = &stderr
	cmd.SysProcAttr = attr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("psql: %w: %s", err, firstError(stderr.String()))
	}
	return nil
}

const restorePrelude = `DO $apadana$
DECLARE
	tables text;
BEGIN
	PERFORM pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid();
	SELECT string_agg(format('%I.%I', schemaname, tablename), ', ') INTO tables FROM pg_tables WHERE schemaname = 'public';
	IF tables IS NOT NULL THEN
		EXECUTE 'LOCK TABLE ' || tables || ' IN ACCESS EXCLUSIVE MODE';
	END IF;
END
$apadana$;
`

func restoreInput(dump io.Reader) io.Reader {
	return io.MultiReader(strings.NewReader(restorePrelude), dump)
}

func postgresBin(name string) string {
	body, err := os.ReadFile("/etc/systemd/system/apadana-postgresql.service")
	if err != nil {
		return ""
	}
	text := string(body)
	const mark = "/usr/lib/postgresql/"
	i := strings.Index(text, mark)
	if i < 0 {
		return ""
	}
	rest := text[i:]
	j := strings.Index(rest, "/bin/postgres")
	if j < 0 {
		return ""
	}
	return rest[:j] + "/bin/" + name
}

func cred(gid int) *syscall.SysProcAttr {
	account, err := user.Lookup("postgres")
	if err != nil {
		return nil
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		return nil
	}
	pgid, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil {
		return nil
	}
	groups := []uint32{uint32(pgid)}
	if gid > 0 {
		groups = append(groups, uint32(gid))
	}
	return &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(pgid), Groups: groups}}
}

func writeToken(runtimeDir, id, token string, uid, gid int) error {
	if !ValidID(id) {
		return ErrFailed
	}
	tmp := filepath.Join(workDir(runtimeDir), id+".status")
	if err := os.WriteFile(tmp, []byte(token+"\n"), 0o600); err != nil {
		return err
	}
	defer os.Remove(tmp)
	return givePanel(tmp, filepath.Join(OutputDir(runtimeDir), id+".status"), uid, gid)
}

var restartServiceUnit = func(unit string) error {
	if exec.Command("/usr/bin/systemctl", "cat", unit).Run() != nil {
		return nil
	}
	return exec.Command("/usr/bin/systemctl", "restart", unit).Run()
}

var stopServiceUnit = func(unit string) error {
	if exec.Command("/usr/bin/systemctl", "cat", unit).Run() != nil {
		return nil
	}
	return exec.Command("/usr/bin/systemctl", "stop", unit).Run()
}

var resetLocalNodeState = func() {
	const dir = "/var/lib/apadana/local-node"
	for _, name := range []string{
		"journal.sqlite",
		"journal.sqlite-shm",
		"journal.sqlite-wal",
		"wireguard-restore.json",
		"wg-counter-continuity.json",
		"applied-stops",
	} {
		_ = os.Remove(filepath.Join(dir, name))
	}
	if out, err := exec.Command("/usr/bin/wg", "show", "apdwg0", "peers").Output(); err == nil {
		for _, peer := range strings.Fields(string(out)) {
			_ = exec.Command("/usr/bin/wg", "set", "apdwg0", "peer", peer, "remove").Run()
		}
	}
}

var restartDelay = 1500 * time.Millisecond

var resetFailedUnit = func(unit string) error {
	return exec.Command("/usr/bin/systemctl", "reset-failed", unit).Run()
}

func RestartRuntimeServices() {
	for _, unit := range []string{"apadana-local-node.socket", "apadana-local-node.service", "apadana-network.service"} {
		_ = stopServiceUnit(unit)
	}
	resetLocalNodeState()
	if ResetRestoredNetworkArtifacts != nil {
		ResetRestoredNetworkArtifacts()
	}
	for _, unit := range []string{"apadana-network.service", "apadana-local-node.socket", "apadana-local-node.service"} {
		_ = resetFailedUnit(unit)
	}
	for _, unit := range []string{"apadana-network.service", "apadana-local-node.socket", "apadana-local-node.service", "apadana-charon.service"} {
		if err := restartServiceUnit(unit); err != nil {
			log.Printf("backup restart %s: %v", unit, err)
		}
	}
}

func restartRestoredServices(job string) string {
	if restartDelay > 0 {
		time.Sleep(restartDelay)
	}
	RestartRuntimeServices()
	if err := restartServiceUnit("apadana-panel.service"); err != nil {
		return jobFailed("restart", job, "restart panel", err, "failed")
	}
	log.Printf("backup restart %s: ok", job)
	return "ok"
}

var SyncRestoredOwnership func(uid, gid int, paths []string) error
var ResetRestoredNetworkArtifacts func()
