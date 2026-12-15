//go:build linux

package localnode

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"apadana.local/apadana/internal/platform/localipc"
)

const managedSeatJournal = "/var/lib/apadana/local-node"
const managedOpenVPNSeatSocket = managedSeatJournal + "/openvpn-seat.sock"
const openVPNSeatMax = 128

func validBrokerRequest(args []string) bool {
	if len(args) != 4 || (args[0] != "openvpn" && args[0] != "l2tp") || (args[1] != "hold" && args[1] != "drop") || len(args[2]) < 1 || len(args[2]) > 96 {
		return false
	}
	for i := range args[2] {
		c := args[2][i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	if args[0] == "l2tp" {
		pid, err := strconv.ParseInt(args[3], 10, 32)
		return err == nil && pid > 0 && strconv.FormatInt(pid, 10) == args[3]
	}
	ip, err := netip.ParseAddr(strings.ReplaceAll(args[3], "x", "."))
	return err == nil && ip.Is4() && strings.ReplaceAll(ip.String(), ".", "x") == args[3]
}

func ProtocolSeatCommand(protocol string, args []string) int {
	args = append([]string{protocol}, args...)
	if os.Geteuid() != 0 || !validBrokerRequest(args) {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ch, err := localipc.Dial(ctx, managedOpenVPNSeatSocket)
	if err != nil {
		return 2
	}
	defer ch.Close()
	if err := ch.Send(ctx, []byte(strings.Join(args, "\x00"))); err != nil {
		return 2
	}
	data, err := ch.ReceiveBounded(ctx, 1)
	if err != nil || len(data) != 1 || data[0] > 2 {
		return 2
	}
	return int(data[0])
}

func startOpenVPNSeatBroker(ctx context.Context, journal string, uid, gid uint32) (func(), error) {
	if journal != managedSeatJournal {
		return func() {}, nil
	}
	return listenOpenVPNSeatBroker(ctx, managedOpenVPNSeatSocket, func(args []string) int {
		return panelSeat(uid, gid, args[1], args[2], args[0], args[3])
	})
}

func listenOpenVPNSeatBroker(ctx context.Context, path string, seat func([]string) int) (func(), error) {
	fi, err := os.Lstat(filepath.Dir(path))
	if err != nil || fi.Mode().Perm() != 0o700 || !fi.IsDir() {
		return nil, ErrRuntime
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Gid != 0 {
		return nil, ErrRuntime
	}
	if fi, err = os.Lstat(path); err == nil {
		stat, ok = fi.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || stat.Gid != 0 || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o660 {
			return nil, ErrRuntime
		}
		d := net.Dialer{Timeout: 250 * time.Millisecond}
		live, probeErr := d.DialContext(ctx, "unix", path)
		if probeErr == nil {
			_ = live.Close()
			return nil, ErrRuntime
		}
		if !errors.Is(probeErr, syscall.ECONNREFUSED) || os.Remove(path) != nil {
			return nil, ErrRuntime
		}
	} else if !os.IsNotExist(err) {
		return nil, ErrRuntime
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, ErrRuntime
	}
	if err := os.Chmod(path, 0o660); err != nil {
		_ = listener.Close()
		return nil, ErrRuntime
	}
	stop := func() { _ = listener.Close() }
	context.AfterFunc(ctx, stop)
	go func() {
		slots := make(chan struct{}, 8)
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				go func(conn *net.UnixConn) {
					defer func() { <-slots }()
					serveOpenVPNSeat(ctx, conn, seat)
				}(conn)
			default:
				_ = conn.Close()
			}
		}
	}()
	return stop, nil
}

func serveOpenVPNSeat(ctx context.Context, conn *net.UnixConn, seat func([]string) int) {
	ch, err := localipc.Wrap(conn, 0)
	if err != nil {
		return
	}
	defer ch.Close()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	data, err := ch.ReceiveBounded(ctx, openVPNSeatMax)
	if err != nil {
		return
	}
	args := strings.Split(string(data), "\x00")
	code := 2
	if validBrokerRequest(args) {
		if result := seat(args); result == 0 || result == 1 {
			code = result
		}
	}
	_ = ch.Send(ctx, []byte{byte(code)})
}
