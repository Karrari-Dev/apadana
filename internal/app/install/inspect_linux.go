//go:build linux

package install

import (
	"context"
	"crypto/sha256"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func runningProductHash() ([32]byte, error) {
	var zero [32]byte
	p, e := os.Executable()
	if e != nil {
		return zero, ErrDependency
	}
	f, e := trustedExecutable(p)
	if e != nil {
		return zero, e
	}
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(int(f.Fd()), &before) != nil || before.Size > 64<<20 {
		return zero, ErrDependency
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, 64<<20+1))
	if e != nil || n != before.Size || unix.Fstat(int(f.Fd()), &after) != nil || fileIdentityOf(before) != fileIdentityOf(after) {
		return zero, ErrDrift
	}
	copy(zero[:], h.Sum(nil))
	return zero, nil
}

func Inspect(ctx context.Context, request Request) (Plan, error) {
	if e := checkContext(ctx); e != nil {
		return Plan{}, e
	}
	if os.Geteuid() != 0 {
		return Plan{}, ErrDenied
	}
	r, e := validateRequest(request)
	if e != nil {
		return Plan{}, e
	}
	if _, e = dependencies(ctx); e != nil {
		return Plan{}, e
	}
	in, e := collectInputs(r)
	if e != nil {
		return Plan{}, e
	}
	defer in.clear()
	actual, e := runningProductHash()
	if e != nil {
		return Plan{}, e
	}
	expected, e := releaseHash(in.release)
	if e != nil || actual != expected {
		return Plan{}, ErrDrift
	}
	digest, e := planDigest(r, in.files)
	if e != nil {
		return Plan{}, e
	}
	p := Plan{request: r, digest: digest}
	for _, f := range in.files {
		p.files = append(p.files, inputFile{path: f.path, hash: f.hash})
	}
	if e = ctx.Err(); e != nil {
		return Plan{}, e
	}
	return p, nil
}
