//go:build linux

package l2tp

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/daemonlog"
)

func PrepareProduct(dir string) error {
	if !exactProductDir(dir) {
		return ErrInvalid
	}
	info, err := os.Lstat(dir)
	created := false
	if err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return ErrInvalid
		}
	} else if os.IsNotExist(err) {
		if err = os.Mkdir(dir, 0700); err != nil {
			return ErrDaemon
		}
		created = true
	} else {
		return ErrDaemon
	}
	if err = alignProduct(dir); err != nil {
		if created {
			_ = os.RemoveAll(dir)
		}
		return err
	}
	return nil
}

func AlignProduct(dir string) error {
	if !exactProductDir(dir) {
		return ErrInvalid
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrInvalid
	}
	return alignProduct(dir)
}

var listenerOwned = map[string]bool{
	"options.xl2tpd": true, "session-up": true, "session-down": true, "calls": true, "caps": true,
	"final": true, "held": true, "live": true, "usage": true, "usage.tmp": true, "xl2tpd.pid": true,
}

func listenerEntries(entries []os.DirEntry) bool {
	for _, entry := range entries {
		if listenerOwned[entry.Name()] {
			return true
		}
	}
	return false
}

func syncProductConfigs(dir string) error {
	confPath := filepath.Join(dir, "xl2tpd.conf")
	optPath := filepath.Join(dir, "options.xl2tpd")
	conf, confErr := os.ReadFile(confPath)
	if confErr == nil {
		if !ConfigAccepted(conf) {
			if err := writeExact(confPath, ProductConfig()); err != nil {
				return err
			}
		}
	} else if !os.IsNotExist(confErr) {
		return ErrDaemon
	} else {
		entries, readErr := os.ReadDir(dir)
		if readErr != nil || listenerEntries(entries) {
			return ErrInvalid
		}
		if err := writeExact(confPath, ProductConfig()); err != nil {
			return err
		}
	}
	options, optErr := os.ReadFile(optPath)
	switch {
	case optErr == nil:
		if !bytes.Equal(options, ProductPPPOptions()) {
			if err := writeExact(optPath, ProductPPPOptions()); err != nil {
				return err
			}
		}
	case os.IsNotExist(optErr):
		if err := writeExact(optPath, ProductPPPOptions()); err != nil {
			return err
		}
	default:
		return ErrDaemon
	}
	return nil
}

func alignProduct(dir string) error {
	if err := syncProductConfigs(dir); err != nil {
		return err
	}
	if err := writeExact(filepath.Join(dir, "session-up"), sessionUpScript()); err != nil {
		return err
	}
	if err := writeExact(filepath.Join(dir, "session-down"), sessionDownScript()); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Join(dir, "session-up"), 0700); err != nil {
		return ErrDaemon
	}
	if err := os.Chmod(filepath.Join(dir, "session-down"), 0700); err != nil {
		return ErrDaemon
	}
	calls := filepath.Join(dir, "calls")
	callInfo, callErr := os.Lstat(calls)
	if os.IsNotExist(callErr) {
		if err := os.Mkdir(calls, 0700); err != nil {
			return ErrDaemon
		}
	} else if callErr != nil || !callInfo.IsDir() || callInfo.Mode()&os.ModeSymlink != 0 {
		return ErrInvalid
	}
	if !productReady(dir) {
		return ErrInvalid
	}
	return nil
}

func ApplyLogins(dir string, logins []Login) error {
	for i := range logins {
		defer clear(logins[i].Password)
	}
	if !productReady(dir) {
		return ErrInvalid
	}
	held, err := readHeld(dir)
	if err != nil {
		return err
	}
	return storeLogins(logins, held, writeChap, endStaleCalls)
}

type Running struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func Start(dir string) (*Running, error) {
	if !productReady(dir) || udpBound(ListenPort) {
		return nil, ErrDaemon
	}
	was443, was500, was4500, wasTCP := tcpBound(443), udpBound(500), udpBound(4500), tcpBound(ListenPort)
	bin, err := exec.LookPath("xl2tpd")
	if err != nil {
		return nil, ErrDaemon
	}
	if err = os.MkdirAll("/run/xl2tpd", 0755); err != nil {
		return nil, ErrDaemon
	}
	runInfo, err := os.Lstat("/run/xl2tpd")
	if err != nil || !runInfo.IsDir() || runInfo.Mode()&os.ModeSymlink != 0 {
		return nil, ErrDaemon
	}
	logFile, err := os.OpenFile(filepath.Join(dir, "xl2tpd.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, ErrDaemon
	}
	cmd := exec.Command(bin, "-D", "-c", filepath.Join(dir, "xl2tpd.conf"), "-p", filepath.Join(dir, "xl2tpd.pid"))
	cmd.Dir = dir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err = cmd.Start(); err != nil {
		_ = logFile.Close()
		return nil, ErrDaemon
	}
	running := &Running{cmd: cmd, done: make(chan struct{})}
	go daemonlog.Cap(logFile, daemonlog.Limit, daemonlog.Every, running.done)
	go func() {
		_ = cmd.Wait()
		_ = logFile.Close()
		close(running.done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-running.done:
			return nil, ErrDaemon
		default:
		}
		if udpBound(ListenPort) && tcpBound(443) == was443 && udpBound(500) == was500 && udpBound(4500) == was4500 && tcpBound(ListenPort) == wasTCP {
			return running, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	running.Stop()
	return nil, ErrDaemon
}

func (r *Running) Done() <-chan struct{} { return r.done }

func (r *Running) Stop() {
	if r == nil || r.cmd == nil || r.cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-r.cmd.Process.Pid, syscall.SIGTERM)
	select {
	case <-r.done:
	case <-time.After(3 * time.Second):
		_ = syscall.Kill(-r.cmd.Process.Pid, syscall.SIGKILL)
		<-r.done
	}
}

func exactProductDir(dir string) bool {
	if dir == "" || !filepath.IsAbs(dir) || strings.ContainsAny(dir, " \t\r\n\"'") {
		return false
	}
	clean := strings.TrimRight(strings.ReplaceAll(filepath.Clean(dir), "\\", "/"), "/")
	return clean == ProductDirectory
}

func Ready(dir string) bool {
	if productReady(dir) {
		return true
	}
	if !configReady(dir) {
		return false
	}
	for _, script := range []struct {
		name string
		body []byte
	}{{"session-up", sessionUpScript()}, {"session-down", sessionDownScript()}} {
		path := filepath.Join(dir, script.name)
		if scriptReady(path, script.body) {
			continue
		}
		if err := replaceScript(path, script.body); err != nil {
			return false
		}
		log.Printf("l2tp %s did not match the product script and was rewritten", script.name)
	}
	return productReady(dir)
}

func replaceScript(path string, body []byte) error {
	info, err := os.Lstat(path)
	if err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return ErrInvalid
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-")
	if err != nil {
		return ErrDaemon
	}
	name := tmp.Name()
	_, writeErr := tmp.Write(body)
	chmodErr := tmp.Chmod(0700)
	closeErr := tmp.Close()
	if writeErr != nil || chmodErr != nil || closeErr != nil {
		_ = os.Remove(name)
		return ErrDaemon
	}
	if err = os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return ErrDaemon
	}
	return nil
}

func productReady(dir string) bool {
	return configReady(dir) && scriptReady(filepath.Join(dir, "session-up"), sessionUpScript()) && scriptReady(filepath.Join(dir, "session-down"), sessionDownScript())
}

func configReady(dir string) bool {
	if !exactProductDir(dir) {
		return false
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	conf, err := os.ReadFile(filepath.Join(dir, "xl2tpd.conf"))
	options, optErr := os.ReadFile(filepath.Join(dir, "options.xl2tpd"))
	if err != nil || optErr != nil || !ConfigAccepted(conf) || !bytes.Equal(options, ProductPPPOptions()) {
		return false
	}
	for _, name := range []string{"xl2tpd.conf", "options.xl2tpd"} {
		file, statErr := os.Lstat(filepath.Join(dir, name))
		if statErr != nil || !file.Mode().IsRegular() || file.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

func scriptReady(path string, body []byte) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode()&0111 == 0 {
		return false
	}
	stored, err := os.ReadFile(path)
	return err == nil && bytes.Equal(stored, body)
}

func writeExact(path string, body []byte) error {
	info, err := os.Lstat(path)
	if err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return ErrInvalid
	}
	if err = os.WriteFile(path, body, 0600); err != nil {
		return ErrDaemon
	}
	stored, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(stored, body) {
		return ErrDaemon
	}
	return nil
}

func endStaleCalls(allowed []Login) error {
	calls := filepath.Join(ProductDirectory, "calls")
	info, err := os.Lstat(calls)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrInvalid
	}
	entries, err := os.ReadDir(calls)
	if err != nil {
		return ErrDaemon
	}
	recorded := make([]string, 0, len(entries))
	for _, entry := range entries {
		recorded = append(recorded, entry.Name())
	}
	for _, name := range staleNames(recorded, allowed) {
		if err = signalRecordedCall(name); err != nil {
			return err
		}
	}
	return nil
}

func signalRecordedCall(name string) error {
	if !command.ValidLoginName(name) {
		return ErrInvalid
	}
	paths, err := callPaths(name)
	if err != nil {
		return err
	}
	for _, path := range paths {
		body, readErr := os.ReadFile(path)
		pid, ok := pidLine(body)
		if readErr != nil || !ok {
			continue
		}
		args, argErr := commandArgs(pid)
		if argErr != nil {
			if os.IsNotExist(argErr) {
				_ = os.Remove(path)
			}
			continue
		}
		if !pppdCommandAccepted(args) {
			continue
		}
		captureFinal(name, pid)
		if err = syscall.Kill(pid, syscall.SIGTERM); err != nil && err != syscall.ESRCH {
			return ErrDaemon
		}
	}
	return nil
}

func recordedCallAlive(path string, pid int) bool {
	args, err := commandArgs(pid)
	if err != nil {
		if os.IsNotExist(err) {
			_ = os.Remove(path)
		}
		return false
	}
	return pppdCommandAccepted(args)
}

func commandArgs(pid int) ([]string, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return nil, err
	}
	parts := bytes.Split(raw, []byte{0})
	args := make([]string, 0, len(parts))
	for _, part := range parts {
		if len(part) > 0 {
			args = append(args, string(part))
		}
	}
	return args, nil
}

func writeChap(logins []Login) error {
	info, err := os.Lstat("/etc/ppp")
	if os.IsNotExist(err) {
		if err = os.Mkdir("/etc/ppp", 0755); err != nil {
			return ErrDaemon
		}
		info, err = os.Lstat("/etc/ppp")
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrInvalid
	}
	var existing []byte
	file, err := os.Lstat(ChapPath)
	if err == nil {
		if !file.Mode().IsRegular() || file.Mode()&os.ModeSymlink != 0 {
			return ErrInvalid
		}
		existing, err = os.ReadFile(ChapPath)
		if err != nil {
			return ErrDaemon
		}
	} else if !os.IsNotExist(err) {
		return ErrDaemon
	}
	merged, err := MergeChap(existing, logins)
	if err != nil {
		clear(existing)
		return err
	}
	defer clear(merged)
	defer clear(existing)
	if bytes.Equal(existing, merged) {
		return nil
	}
	tmp := ChapPath + ".apadana-tmp"
	tmpInfo, statErr := os.Lstat(tmp)
	if statErr == nil && (tmpInfo.Mode()&os.ModeSymlink != 0 || !tmpInfo.Mode().IsRegular()) {
		return ErrInvalid
	}
	if err = os.WriteFile(tmp, merged, 0600); err != nil {
		return ErrDaemon
	}
	if err = os.Rename(tmp, ChapPath); err != nil {
		_ = os.Remove(tmp)
		return ErrDaemon
	}
	stored, err := os.ReadFile(ChapPath)
	if err != nil || !bytes.Equal(stored, merged) {
		clear(stored)
		return ErrDaemon
	}
	clear(stored)
	return nil
}

func udpBound(port int) bool { return bound("/proc/net/udp", port) || bound("/proc/net/udp6", port) }

func tcpBound(port int) bool { return bound("/proc/net/tcp", port) || bound("/proc/net/tcp6", port) }

func bound(path string, port int) bool {
	body, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	needle := fmt.Sprintf(":%04x", port)
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		local := strings.ToLower(fields[1])
		state := fields[3]
		if strings.HasSuffix(local, needle) && (state == "07" || state == "0A") {
			return true
		}
	}
	return false
}
