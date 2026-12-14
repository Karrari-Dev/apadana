//go:build linux

package sslhost

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func Import(req ImportRequest) error {
	if os.Geteuid() != 0 {
		return ImportError("helper")
	}
	account, err := user.Lookup("apadana")
	if err != nil {
		return ImportError("helper")
	}
	uid, uerr := strconv.Atoi(account.Uid)
	gid, gerr := strconv.Atoi(account.Gid)
	if uerr != nil || gerr != nil || uid <= 0 || gid <= 0 {
		return ImportError("helper")
	}
	return importTo(Root, req, func() error {
		if syscall.Setgroups(nil) != nil || syscall.Setgid(gid) != nil || syscall.Setuid(uid) != nil {
			return ImportError("helper")
		}
		return nil
	})
}

func importTo(root string, req ImportRequest, beforeWrite func() error) error {
	if !req.Valid() {
		return ImportError("path")
	}
	cert, err := readRegularPEM(req.CertificatePath)
	if err != nil {
		return ImportError("certificate-file")
	}
	defer clear(cert)
	key, err := readRegularPEM(req.PrivateKeyPath)
	if err != nil {
		return ImportError("private-key-file")
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil || len(pair.Certificate) == 0 {
		return ImportError("certificate-pair")
	}
	for i, raw := range pair.Certificate {
		leaf, err := x509.ParseCertificate(raw)
		if err != nil {
			return ImportError("certificate-pair")
		}
		now := time.Now()
		if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			return ImportError("certificate-date")
		}
		if i == 0 && leaf.VerifyHostname(req.Hostname) != nil {
			return ImportError("certificate-host")
		}
	}
	if err := beforeWrite(); err != nil {
		return err
	}
	dir := Dir(root, req.Surface, req.ResellerID, req.Hostname)
	if os.MkdirAll(dir, 0700) != nil {
		return ImportError("storage")
	}
	stage, err := os.MkdirTemp(dir, ".manual-")
	if err != nil {
		return ImportError("storage")
	}
	defer os.RemoveAll(stage)
	if os.WriteFile(filepath.Join(stage, "fullchain.pem"), cert, 0644) != nil ||
		os.WriteFile(filepath.Join(stage, "privkey.pem"), key, 0600) != nil {
		return ImportError("storage")
	}
	dest := filepath.Join(dir, "manual")
	if err = os.Rename(stage, dest); err == nil {
		return nil
	}
	if err = unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, dest, unix.RENAME_EXCHANGE); err != nil {
		return ImportError("storage")
	}
	return nil
}

func readRegularPEM(name string) ([]byte, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > MaxPEM {
		return nil, os.ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxPEM+1))
	if err != nil || len(raw) > MaxPEM {
		clear(raw)
		return nil, os.ErrInvalid
	}
	return raw, nil
}
