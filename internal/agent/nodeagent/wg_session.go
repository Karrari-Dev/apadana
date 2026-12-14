package nodeagent

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"apadana.local/apadana/internal/protocols/sessioncount"
	"apadana.local/apadana/internal/protocols/sessionview"
)

func wireGuardPeerArgs(iface, key, address string, stop, present bool, have string) ([]string, bool) {
	args, ok := sessioncount.PeerArgs(iface, key, address, stop, present, have)
	if ok && stop {
		noteWirePeerGone(key)
	}
	return args, ok
}

var wireLives = struct {
	sync.Mutex
	life map[string]string
	at   map[string]int64
}{life: map[string]string{}, at: map[string]int64{}}

func noteWirePeerGone(public string) {
	key, ok := sessioncount.CanonicalKey(public)
	if !ok {
		return
	}
	now := time.Now()
	wireLives.Lock()
	defer wireLives.Unlock()
	if len(wireLives.life) >= 4096 {
		for k, at := range wireLives.at {
			if now.Unix()-at > 3600 {
				delete(wireLives.life, k)
				delete(wireLives.at, k)
			}
		}
	}
	wireLives.life[key] = strconv.FormatInt(now.UnixNano(), 36)
	wireLives.at[key] = now.Unix()
}

func wirePeerLife(key string) string {
	wireLives.Lock()
	defer wireLives.Unlock()
	return wireLives.life[key]
}

func wireGuardSessionID(public string) (string, string, bool) {
	key, ok := sessioncount.CanonicalKey(public)
	if !ok {
		return "", "", false
	}
	return sessionview.WireGuardID(key), key, true
}

func hostOnly(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" || endpoint == "(none)" {
		return ""
	}
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil || net.ParseIP(host) == nil {
		return ""
	}
	return host
}

func wireGuardStillHeld(stoppedAt, handshake int64, endpoint bool, now, releaseSeconds int64) bool {
	if stoppedAt <= 0 || releaseSeconds < 1 {
		return false
	}
	if !endpoint || handshake <= 0 {
		return false
	}
	if handshake <= stoppedAt {
		return true
	}
	return now-handshake <= releaseSeconds
}
