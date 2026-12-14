//go:build linux

package install

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"

	"golang.org/x/sys/unix"
)

type installState struct {
	own      ownership
	material material
	seed     [32]byte
	admin    bootstrapAdmin
	receipt  fileIdentity
}

func (installState) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "install.State[redacted]") }

func (s *installState) clear() { s.material.clear(); clear(s.seed[:]); s.admin.clear() }
func installLock(name string) (func(), error) {
	if os.Geteuid() != 0 {
		return nil, ErrDenied
	}
	parent, e := openParent(name)
	if e != nil {
		return nil, e
	}
	defer unix.Close(parent)
	fd, e := unix.Openat(parent, filepath.Base(name), unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return nil, ErrStorage
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != 0 || st.Nlink != 1 || st.Size != 0 {
		unix.Close(fd)
		return nil, ErrConflict
	}
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		unix.Close(fd)
		return nil, ErrBusy
	}
	return func() { _ = unix.Flock(fd, unix.LOCK_UN); _ = unix.Close(fd) }, nil
}
func (s *installState) save() error {
	if s.own.Revision == math.MaxInt64 {
		return ErrPartial
	}
	s.own.Revision++
	raw, e := signOwnership(s.own, s.seed)
	defer clear(raw)
	if e != nil {
		return e
	}
	id, e := atomicFile(stateDirectory+"/ownership.json", raw, 0600, 0, 0, &s.receipt)
	if e != nil {
		return e
	}
	s.receipt = id
	return nil
}
func (s *installState) intent(name string) error {
	changed, e := stepIntent(&s.own, name, s.own.RequestSHA256)
	if e != nil {
		return e
	}
	if changed {
		return s.save()
	}
	return nil
}
func (s *installState) finish(name string) error {
	changed, e := stepComplete(&s.own, name, s.own.RequestSHA256)
	if e != nil {
		return e
	}
	if changed {
		return s.save()
	}
	return nil
}
func readInstallState() (installState, error) {
	var s installState
	b, e := privateInput(stateDirectory+"/receipt.seed", 32)
	if e != nil {
		return s, ErrPartial
	}
	if len(b) != 32 {
		clear(b)
		return installState{}, ErrPartial
	}
	copy(s.seed[:], b)
	clear(b)
	raw, e := privateInput(stateDirectory+"/ownership.json", maxOwnershipFileBytes)
	if e != nil {
		s.clear()
		return installState{}, ErrPartial
	}
	s.own, e = readOwnership(raw, s.seed)
	clear(raw)
	if e != nil {
		s.clear()
		return installState{}, e
	}
	_, s.receipt, e = hashRegular(stateDirectory+"/ownership.json", 0, 0, 0600, maxOwnershipFileBytes)
	if e != nil {
		s.clear()
		return installState{}, e
	}
	b, e = privateInput(stateDirectory+"/material.json", 8192)
	if e != nil {
		s.clear()
		return installState{}, e
	}
	s.material, e = parseMaterial(b)
	clear(b)
	if e != nil {
		s.clear()
		return installState{}, e
	}
	b, e = privateInput(stateDirectory+"/admin-bootstrap.json", 4096)
	if e != nil {
		s.clear()
		return installState{}, e
	}
	e = decodeStrict(b, 4096, &s.admin)
	clear(b)
	if e != nil || !s.admin.valid() || s.material.NodeID != s.own.NodeID || s.material.InterfaceID != s.own.InterfaceID || s.material.NamespaceID != s.own.NamespaceID || base64.StdEncoding.EncodeToString(s.material.WGPublic[:]) != s.own.WGPublicKey {
		s.clear()
		return installState{}, ErrDrift
	}
	for _, path := range []string{stateDirectory + "/material.json", stateDirectory + "/admin-bootstrap.json"} {
		if e = s.verifyFile(path); e != nil {
			s.clear()
			return installState{}, e
		}
	}
	return s, nil
}
func (s *installState) verifyFile(path string) error {
	for _, f := range s.own.Files {
		if f.Path == path {
			hash, _, e := hashRegular(path, f.UID, f.GID, f.Mode, 64<<20)
			if e != nil {
				return e
			}
			if hexBytes(hash[:]) != f.SHA256 {
				return ErrDrift
			}
			return nil
		}
	}
	return ErrConflict
}
func (s *installState) publishFile(f managedFile) error {
	hash := sha256.Sum256(f.data)
	for _, known := range s.own.Files {
		if known.Path == f.path {
			if known.SHA256 != hexBytes(hash[:]) || known.Mode != f.mode || known.UID != f.uid || known.GID != f.gid {
				return ErrDrift
			}
			if _, e := os.Lstat(f.path); e == nil {
				return s.verifyFile(f.path)
			} else if !errors.Is(e, os.ErrNotExist) {
				return ErrStorage
			}
			_, e := atomicFile(f.path, f.data, f.mode, f.uid, f.gid, nil)
			return e
		}
	}
	if _, e := os.Lstat(f.path); !errors.Is(e, os.ErrNotExist) {
		return ErrConflict
	}
	if e := addOwnedFile(&s.own, f.path, f.data, f.mode, f.uid, f.gid); e != nil {
		return e
	}
	if e := s.save(); e != nil {
		return e
	}
	_, e := atomicFile(f.path, f.data, f.mode, f.uid, f.gid, nil)
	return e
}
func (s *installState) directory(path string, mode, uid, gid uint32) error {
	if !installDirectoryPath(path) {
		return ErrInvalid
	}
	if handled, e := runtimeDirectoryOverride(s, path, mode, uid, gid); handled {
		return e
	}
	parent, e := openParent(path)
	if e != nil {
		return e
	}
	defer unix.Close(parent)
	for _, known := range s.own.Directories {
		if known.Path == path {
			var st unix.Stat_t
			if unix.Fstatat(parent, filepath.Base(path), &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(st.Dev) != known.Device || st.Ino != known.Inode || st.Mode&07777 != mode || st.Uid != uid || st.Gid != gid {
				return ErrDrift
			}
			return nil
		}
	}
	if e = unix.Mkdirat(parent, filepath.Base(path), 0700); e != nil {
		return ErrPartial
	}
	fd, e := unix.Openat(parent, filepath.Base(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return ErrPartial
	}
	defer unix.Close(fd)
	if unix.Fchown(fd, int(uid), int(gid)) != nil || unix.Fchmod(fd, mode) != nil || unix.Fsync(parent) != nil {
		return ErrPartial
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return ErrPartial
	}
	s.own.Directories = append(s.own.Directories, ownedDirectory{path, uint64(st.Dev), st.Ino, mode, uid, gid})
	return s.save()
}
func freshInstallState(ctx context.Context, r Request, in inputs, f systemFacts, digest [32]byte) (installState, error) {
	var s installState
	for _, path := range []string{dataDirectory, configDirectory, "/opt/apadana", "/run/apadana", "/etc/systemd/system/apadana-panel.service", "/etc/systemd/system/apadana-local-node.socket", "/etc/systemd/system/apadana-local-node.service", "/etc/systemd/system/apadana-network.service", "/etc/systemd/system/apadana-postgresql.service"} {
		if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
			return s, ErrConflict
		}
	}
	if f.apiExists {
		return s, ErrConflict
	}
	uid, gid, e := chooseAccounts()
	if e != nil {
		return s, e
	}
	stage := "/var/lib/.apadana-install-" + r.OperationID
	if _, e = os.Lstat(stage); !errors.Is(e, os.ErrNotExist) {
		return s, ErrPartial
	}
	s.material, s.seed, e = newMaterial()
	if e != nil {
		return s, e
	}
	s.admin = bootstrapAdmin{SetupTokenHash: in.setupHash}
	if !s.admin.valid() {
		s.clear()
		return installState{}, ErrInvalid
	}
	s.own = ownership{Schema: 1, Revision: 1, OperationID: r.OperationID, RequestSHA256: hexBytes(digest[:]), NodeID: s.material.NodeID, InterfaceID: s.material.InterfaceID, NamespaceID: s.material.NamespaceID, APIUID: uid, APIGID: gid, PostgresUID: f.pgUID, PostgresGID: f.pgGID, WGPublicKey: base64.StdEncoding.EncodeToString(s.material.WGPublic[:]), Release: in.release}
	materialBytes, _ := json.Marshal(s.material)
	adminBytes, _ := json.Marshal(s.admin)
	defer clear(materialBytes)
	defer clear(adminBytes)
	if e = addOwnedFile(&s.own, stateDirectory+"/material.json", materialBytes, 0600, 0, 0); e != nil {
		s.clear()
		return installState{}, e
	}
	if e = addOwnedFile(&s.own, stateDirectory+"/admin-bootstrap.json", adminBytes, 0600, 0, 0); e != nil {
		s.clear()
		return installState{}, e
	}
	if _, e = stepIntent(&s.own, "accounts", s.own.RequestSHA256); e != nil {
		s.clear()
		return installState{}, e
	}
	if os.Mkdir(stage, 0755) != nil || os.Chmod(stage, 0755) != nil || os.Mkdir(stage+"/install", 0700) != nil {
		s.clear()
		return installState{}, ErrPartial
	}
	for _, d := range []struct {
		actual, final string
		mode          uint32
	}{{stage, dataDirectory, 0755}, {stage + "/install", stateDirectory, 0700}} {
		var st unix.Stat_t
		if unix.Stat(d.actual, &st) != nil {
			s.clear()
			return installState{}, ErrPartial
		}
		s.own.Directories = append(s.own.Directories, ownedDirectory{d.final, uint64(st.Dev), st.Ino, d.mode, 0, 0})
	}
	raw, e := signOwnership(s.own, s.seed)
	defer clear(raw)
	if e != nil {
		s.clear()
		return installState{}, e
	}
	for _, f := range []managedFile{{stage + "/install/material.json", materialBytes, 0600, 0, 0}, {stage + "/install/admin-bootstrap.json", adminBytes, 0600, 0, 0}, {stage + "/install/receipt.seed", s.seed[:], 0600, 0, 0}, {stage + "/install/ownership.json", raw, 0600, 0, 0}} {
		if _, e = atomicFile(f.path, f.data, f.mode, f.uid, f.gid, nil); e != nil {
			s.clear()
			return installState{}, ErrPartial
		}
	}
	parent, e := openParent(dataDirectory)
	if e != nil {
		s.clear()
		return installState{}, e
	}
	defer unix.Close(parent)
	if unix.Renameat2(parent, filepath.Base(stage), parent, filepath.Base(dataDirectory), unix.RENAME_NOREPLACE) != nil || unix.Fsync(parent) != nil {
		s.clear()
		return installState{}, ErrPartial
	}
	s.clear()
	return readInstallState()
}

func Apply(ctx context.Context, request Request) (out Result, err error) {
	if e := checkContext(ctx); e != nil {
		return out, e
	}
	if os.Geteuid() != 0 {
		return out, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	release, e := installLock("/run/apadana-install.lock")
	if e != nil {
		return out, e
	}
	defer release()
	plan, e := Inspect(ctx, request)
	if e != nil {
		return out, e
	}
	in, e := collectInputs(plan.request)
	if e != nil {
		return out, e
	}
	defer in.clear()
	digest, e := planDigest(plan.request, in.files)
	if e != nil || digest != plan.digest {
		return out, ErrDrift
	}
	facts, e := dependencies(ctx)
	if e != nil {
		return out, e
	}
	var s installState
	if _, e = os.Lstat(dataDirectory); errors.Is(e, os.ErrNotExist) {
		s, e = freshInstallState(ctx, plan.request, in, facts, digest)
	} else {
		s, e = readInstallState()
	}
	if e != nil {
		return out, e
	}
	defer s.clear()
	out.State = "partial"
	defer func() {
		out.ReceiptRevision = s.own.Revision
		if err != nil && out.Completed > 0 {
			out.Blocked++
		}
	}()
	if s.own.OperationID != request.OperationID || s.own.RequestSHA256 != hexBytes(digest[:]) || s.own.PostgresUID != facts.pgUID || s.own.PostgresGID != facts.pgGID {
		return out, ErrDrift
	}
	stepRun := func(name string, work func() error) error {
		was := completed(s.own, name)
		if e := s.intent(name); e != nil {
			return e
		}
		if e := work(); e != nil {
			return e
		}
		if e := s.finish(name); e != nil {
			return e
		}
		if was {
			out.Unchanged++
		} else {
			out.Completed++
		}
		return nil
	}
	if e = stepRun("accounts", func() error { return ensureAccounts(ctx, s.own) }); e != nil {
		return out, e
	}
	if e = stepRun("directories", func() error {
		for _, d := range []struct {
			path           string
			mode, uid, gid uint32
		}{{"/opt/apadana", 0755, 0, 0}, {"/opt/apadana/bin", 0755, 0, 0}, {configDirectory, 0755, 0, 0}, {dataDirectory + "/api", 0700, s.own.APIUID, s.own.APIGID}, {dataDirectory + "/local-node", 0700, 0, 0}, {dataDirectory + "/wireguard", 0700, 0, 0}, {dataDirectory + "/policy", 0700, 0, 0}, {dataDirectory + "/policy/" + s.own.InterfaceID, 0700, 0, 0}, {postgresData, 0700, s.own.PostgresUID, s.own.PostgresGID}, {"/run/apadana", 0755, 0, 0}, {postgresSocket, 0755, s.own.PostgresUID, s.own.PostgresGID}} {
			if e := s.directory(d.path, d.mode, d.uid, d.gid); e != nil {
				return e
			}
		}
		if e := installProtocolHostFiles(s.own.APIGID); e != nil {
			return e
		}
		_ = runDiscard(ctx, toolSystemctl, "reload", "apparmor.service")
		return nil
	}); e != nil {
		return out, e
	}
	if e = stepRun("files", func() error {
		files, e := renderFiles(plan.request, in, s.material, s.own.APIUID, s.own.APIGID, facts.pgMajor)
		if e != nil {
			return e
		}
		defer func() {
			for i := range files {
				files[i].clear()
			}
		}()
		for _, f := range files {
			if e = s.publishFile(f); e != nil {
				return e
			}
		}
		path, e := os.Executable()
		if e != nil {
			return ErrStorage
		}
		f, e := trustedExecutable(path)
		if e != nil {
			return e
		}
		defer f.Close()
		b, e := io.ReadAll(io.LimitReader(f, (64<<20)+1))
		defer clear(b)
		if e != nil || len(b) > 64<<20 {
			return ErrDependency
		}
		h := sha256.Sum256(b)
		if hexBytes(h[:]) != s.own.Release.SHA256 {
			return ErrDrift
		}
		return s.publishFile(managedFile{productBinary, b, 0755, 0, 0})
	}); e != nil {
		return out, e
	}
	if e = stepRun("postgres-init", func() error { return initializePostgres(ctx, &s) }); e != nil {
		return out, e
	}
	if e = stepRun("units", func() error {
		names := []string{}
		for name := range renderUnits() {
			names = append(names, "/etc/systemd/system/"+name)
		}
		sort.Strings(names)
		if e := runDiscard(ctx, toolSystemdAnalyze, append([]string{"verify"}, names...)...); e != nil {
			return e
		}
		return runDiscard(ctx, toolSystemctl, "daemon-reload")
	}); e != nil {
		return out, e
	}
	if e = stepRun("postgres-start", func() error { return runDiscard(ctx, toolSystemctl, "start", "apadana-postgresql.service") }); e != nil {
		return out, e
	}
	if e = stepRun("database", func() error { return requestPostgresBootstrap(ctx, s, plan.request) }); e != nil {
		return out, e
	}
	if e = stepRun("network", func() error { return runDiscard(ctx, toolSystemctl, "start", "apadana-network.service") }); e != nil {
		return out, e
	}
	if e = stepRun("ready", func() error {
		if e := runDiscard(ctx, toolSystemctl, "enable", "apadana-postgresql.service", "apadana-network.service", "apadana-local-node.socket", "apadana-panel.service"); e != nil {
			return e
		}
		if e := runDiscard(ctx, toolSystemctl, "start", "apadana-local-node.socket", "apadana-panel.service"); e != nil {
			return e
		}
		return installedReadiness(ctx, plan.request, in)
	}); e != nil {
		return out, e
	}
	out.State = "installed"
	out.Blocked = 0
	return out, nil
}

func installError(ctx context.Context, e error) error {
	if e == nil {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	for _, v := range []error{ErrInvalid, ErrDenied, ErrUnsupported, ErrDependency, ErrConflict, ErrDrift, ErrStorage, ErrNetwork, ErrPartial, ErrBusy} {
		if errors.Is(e, v) {
			return v
		}
	}
	return ErrPartial
}
