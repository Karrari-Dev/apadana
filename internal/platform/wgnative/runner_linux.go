//go:build linux

package wgnative

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

const wgPath = "/usr/bin/wg"
const childTimeout = 2 * time.Second

func newPlatformDriver() (*Driver, error) {
	if err := trustedExecutable(wgPath); err != nil {
		return nil, ErrNative
	}
	return &Driver{run: func(ctx context.Context, args []string, secret *[32]byte, guard MutationGuard) ([]byte, error) {
		return runCommand(ctx, wgPath, args, secret, guard)
	}, runMany: func(ctx context.Context, args []string, secrets [][32]byte, guard MutationGuard) ([]byte, error) {
		return runCommandMany(ctx, wgPath, args, secrets, guard)
	}, checkIndex: func(i Interface) error {
		got, err := net.InterfaceByName(i.Name)
		if err != nil || got.Index != i.Index {
			return ErrIdentity
		}
		return nil
	}}, nil
}

func trustedExecutable(path string) error {
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
			return ErrNative
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return ErrNative
		}
		if current == path {
			if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
				return ErrNative
			}
		} else if !info.IsDir() {
			return ErrNative
		}
		if current == "/" {
			break
		}
	}
	return nil
}

type boundedCapture struct {
	data     []byte
	limit    int
	keep     bool
	exceeded bool
	cancel   context.CancelFunc
}

func (b *boundedCapture) Write(p []byte) (int, error) {
	remaining := b.limit - len(b.data)
	if len(p) > remaining {
		if b.keep && remaining > 0 {
			b.data = append(b.data, p[:remaining]...)
		}
		b.exceeded = true
		b.cancel()
		return 0, ErrOutputLimit
	}
	if b.keep {
		b.data = append(b.data, p...)
	} else {
		b.data = b.data[:len(b.data)+len(p)]
	}
	return len(p), nil
}

func runCommand(ctx context.Context, path string, args []string, secret *[32]byte, guard MutationGuard) ([]byte, error) {
	if ctx == nil {
		return nil, ErrInvalid
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if len(args) > 0 && args[0] == "set" && guard == nil {
		return nil, ErrGuardDenied
	}
	bounded, cancel := context.WithTimeout(ctx, childTimeout)
	defer cancel()
	cmd := exec.CommandContext(bounded, path, args...)
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "WG_ENDPOINT_RESOLUTION_RETRIES=0"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	stdout := &boundedCapture{limit: maxOutput, keep: true, cancel: cancel}

	stderr := &boundedCapture{limit: maxStderr, data: make([]byte, 0, maxStderr), cancel: cancel}
	defer wipe(stderr.data)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if secret != nil {
		readEnd, writeEnd, err := os.Pipe()
		if err != nil {
			return nil, ErrNative
		}
		defer readEnd.Close()
		var encoded [45]byte
		base64.StdEncoding.Encode(encoded[:44], secret[:])
		encoded[44] = '\n'
		_, err = writeEnd.Write(encoded[:])
		wipe(encoded[:])
		closeErr := writeEnd.Close()
		if err != nil || closeErr != nil {
			return nil, ErrNative
		}
		cmd.ExtraFiles = []*os.File{readEnd}
	}

	if err := contextError(bounded); err != nil {
		return nil, err
	}
	if guard != nil && guard(bounded) != nil {
		return nil, ErrGuardDenied
	}
	if err := contextError(bounded); err != nil {
		return nil, err
	}
	err := cmd.Start()
	if err == nil {
		err = cmd.Wait()
	}

	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	if stdout.exceeded || stderr.exceeded {
		wipe(stdout.data)
		return nil, ErrOutputLimit
	}
	if bounded.Err() != nil {
		wipe(stdout.data)
		if errors.Is(bounded.Err(), context.DeadlineExceeded) {
			return nil, ErrTimeout
		}
		return nil, ErrCanceled
	}
	if err != nil {
		wipe(stdout.data)
		return nil, ErrNative
	}
	return stdout.data, nil
}

func runCommandMany(ctx context.Context, path string, args []string, secrets [][32]byte, guard MutationGuard) ([]byte, error) {
	if ctx == nil || len(secrets) < 2 || len(secrets) > 200 {
		return nil, ErrInvalid
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if len(args) == 0 || args[0] != "set" || guard == nil {
		return nil, ErrGuardDenied
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, path, args...)
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "WG_ENDPOINT_RESOLUTION_RETRIES=0"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	stdout := &boundedCapture{limit: maxOutput, keep: true, cancel: cancel}
	stderr := &boundedCapture{limit: maxStderr, data: make([]byte, 0, maxStderr), cancel: cancel}
	defer wipe(stderr.data)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	extra := make([]*os.File, 0, len(secrets))
	defer func() {
		for _, file := range extra {
			_ = file.Close()
		}
	}()
	for i := range secrets {
		readEnd, writeEnd, err := os.Pipe()
		if err != nil {
			return nil, ErrNative
		}
		var encoded [45]byte
		base64.StdEncoding.Encode(encoded[:44], secrets[i][:])
		encoded[44] = '\n'
		_, err = writeEnd.Write(encoded[:])
		wipe(encoded[:])
		wipe(secrets[i][:])
		closeErr := writeEnd.Close()
		if err != nil || closeErr != nil {
			_ = readEnd.Close()
			return nil, ErrNative
		}
		extra = append(extra, readEnd)
	}
	cmd.ExtraFiles = extra
	if err := contextError(bounded); err != nil {
		return nil, err
	}
	if guard(bounded) != nil {
		return nil, ErrGuardDenied
	}
	if err := contextError(bounded); err != nil {
		return nil, err
	}
	err := cmd.Start()
	if err == nil {
		err = cmd.Wait()
	}
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	if stdout.exceeded || stderr.exceeded {
		wipe(stdout.data)
		return nil, ErrOutputLimit
	}
	if bounded.Err() != nil {
		wipe(stdout.data)
		if errors.Is(bounded.Err(), context.DeadlineExceeded) {
			return nil, ErrTimeout
		}
		return nil, ErrCanceled
	}
	if err != nil {
		wipe(stdout.data)
		return nil, ErrNative
	}
	return stdout.data, nil
}
