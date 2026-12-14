package panelapi

import (
	"net"
	"strconv"
	"time"
)

var publicDoorWait = 1200 * time.Millisecond

func publicDoorOpen(host string, port int) bool {
	if host == "" || port < 1 || port > 65535 {
		return false
	}
	address := net.JoinHostPort(host, strconv.Itoa(port))
	deadline := time.Now().Add(publicDoorWait)
	for {
		conn, err := net.DialTimeout("tcp", address, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(40 * time.Millisecond)
	}
}
