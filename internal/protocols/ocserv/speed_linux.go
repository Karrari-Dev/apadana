//go:build linux

package ocserv

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/command"
)

func Shape(device, network, address string, kbps *int64) error {
	if err := speedTarget(device, network, address); err != nil {
		return err
	}
	if kbps != nil && (*kbps < 0 || *kbps > 100000000) {
		return ErrInvalid
	}
	token, ok := classToken(address)
	if !ok {
		return ErrInvalid
	}
	if kbps == nil || *kbps == 0 {
		if err := clearShape(device, token); err != nil {
			return err
		}
		return clearIngress(device, token)
	}
	if err := ensureSpeedRoot(device); err != nil {
		return err
	}
	rate := strconv.FormatInt(*kbps, 10) + "kbit"
	burst := strconv.FormatInt(burstFor(*kbps), 10)
	pref := strconv.FormatUint(hexToken(token), 10)
	if err := runTC("class", "replace", "dev", device, "parent", "1:", "classid", "1:"+token, "htb", "rate", rate, "ceil", rate, "burst", burst, "cburst", "1600", "quantum", "1514"); err != nil {
		return err
	}
	if err := runTC("filter", "replace", "dev", device, "parent", "1:", "protocol", "ip", "pref", pref, "handle", "0x"+token, "flower", "skip_hw", "dst_ip", address, "classid", "1:"+token); err != nil {
		return err
	}
	return shapeIngress(device, address, token, rate, burst)
}

func shapeIngress(device, address, token, rate, burst string) error {
	ifb, ok := ingressName(device)
	if !ok {
		return ErrInvalid
	}
	if err := ensureIngressPath(device, ifb); err != nil {
		return err
	}
	pref := strconv.FormatUint(hexToken(token), 10)
	if err := runTC("class", "replace", "dev", ifb, "parent", "1:", "classid", "1:"+token, "htb", "rate", rate, "ceil", rate, "burst", burst, "cburst", "1600", "quantum", "1514"); err != nil {
		return err
	}
	return runTC("filter", "replace", "dev", ifb, "parent", "1:", "protocol", "ip", "pref", pref, "handle", "0x"+token, "flower", "skip_hw", "src_ip", address, "classid", "1:"+token)
}

func ensureIngressPath(tun, ifb string) error {
	if err := ensureIFB(ifb); err != nil {
		return err
	}
	if err := ensureSpeedRoot(ifb); err != nil {
		return err
	}
	out, err := tcOutput("qdisc", "show", "dev", tun)
	if err != nil {
		return ErrDaemon
	}
	if !bytes.Contains(out, []byte("qdisc ingress")) {
		if err = runTC("qdisc", "add", "dev", tun, "handle", "ffff:", "ingress"); err != nil {
			return err
		}
	}
	shown, err := tcOutput("filter", "show", "dev", tun, "parent", "ffff:")
	if err == nil && bytes.Contains(shown, []byte(ifb)) {
		return nil
	}
	return runTC("filter", "replace", "dev", tun, "parent", "ffff:", "protocol", "ip", "pref", "1", "u32", "match", "u32", "0", "0", "action", "mirred", "egress", "redirect", "dev", ifb)
}

func ensureIFB(name string) error {
	if name == "" || name == "apocs0" || name == "ocstmp0" || name == "apdwg0" || name == "apovpn0" || name == "apovpn1" || name == "ovpifb0" || name == "ovpifb1" || strings.HasPrefix(name, "apd") {
		return ErrInvalid
	}
	out, err := linkCombined("link", "show", "dev", name)
	if err != nil || !bytes.Contains(out, []byte(name)) {
		if err = runLink("link", "add", "name", name, "type", "ifb"); err != nil {
			return err
		}
	}
	return runLink("link", "set", "dev", name, "up")
}

func clearIngress(device, token string) error {
	ifb, ok := ingressName(device)
	if !ok {
		return ErrInvalid
	}
	pref := strconv.FormatUint(hexToken(token), 10)
	if err := runTCAllowMissing("filter", "del", "dev", ifb, "parent", "1:", "protocol", "ip", "pref", pref); err != nil {
		return err
	}
	return runTCAllowMissing("class", "del", "dev", ifb, "classid", "1:"+token)
}

func (r *Running) ApplySpeeds(limits []SpeedLimit) error {
	return r.applySpeeds(limits, false)
}

func (r *Running) MergeSpeeds(limits []SpeedLimit) error {
	return r.applySpeeds(limits, true)
}

func (r *Running) applySpeeds(limits []SpeedLimit, merge bool) error {
	if r == nil || len(limits) > 1<<16 {
		return ErrInvalid
	}
	rates := make(map[string]*int64, len(limits))
	for _, limit := range limits {
		if !command.ValidLoginName(limit.Name) || limit.Kbps != nil && (*limit.Kbps < 0 || *limit.Kbps > 100000000) {
			return ErrInvalid
		}
		if _, seen := rates[limit.Name]; seen {
			return ErrInvalid
		}
		rate := limit.Kbps
		if rate != nil && *rate == 0 {
			rate = nil
		}
		rates[limit.Name] = rate
	}
	raw, err := os.ReadFile(filepath.Join(r.dir, "ocserv.conf"))
	if err != nil {
		return ErrDaemon
	}
	_, network, err := configuredTunnel(string(raw))
	if err != nil {
		return err
	}
	desired := map[string]sessionPeer{}
	wanted := map[string]*int64{}
	var first error
	partial := merge
	for name, rate := range rates {
		peers, addrErr := r.userAddresses(name)
		if addrErr != nil {
			if first == nil {
				first = addrErr
			}
			partial = true
			continue
		}
		for _, peer := range peers {
			if err = speedTarget(peer.Device, network, peer.Address); err != nil {
				if first == nil {
					first = err
				}
				partial = true
				continue
			}
			if _, seen := desired[peer.Address]; seen {
				if first == nil {
					first = ErrInvalid
				}
				partial = true
				continue
			}
			desired[peer.Address] = peer
			wanted[peer.Address] = rate
		}
	}
	r.shapedMu.Lock()
	defer r.shapedMu.Unlock()
	if !partial && !r.swept {
		if err = r.sweepIngress(desired); err != nil {
			if first == nil {
				first = err
			}
		} else {
			r.swept = true
		}
	}
	if len(desired) == 0 && len(r.shaped) == 0 {
		return first
	}
	now := time.Now()
	ifbs := map[string]int{}
	next := make(map[string]shapedSession, len(desired))
	for address, peer := range desired {
		want := shapedSession{device: peer.Device, kbps: kbpsValue(wanted[address]), dev: linkIndex(peer.Device)}
		if ifb, ok := ingressName(peer.Device); ok {
			if _, done := ifbs[ifb]; !done {
				ifbs[ifb] = linkIndex(ifb)
			}
			want.ifb = ifbs[ifb]
		}
		if have, ok := r.shaped[address]; ok && have.device == want.device && have.kbps == want.kbps && want.dev > 0 && have.dev == want.dev && (want.kbps == 0 || want.ifb > 0 && have.ifb == want.ifb) && now.Sub(have.at) < shapeRefresh {
			next[address] = have
			continue
		}
		if err = Shape(peer.Device, network, address, wanted[address]); err != nil {
			if first == nil {
				first = err
			}
			if previous, ok := r.shaped[address]; ok {
				previous.kbps = -1
				next[address] = previous
			}
			continue
		}
		if ifb, ok := ingressName(peer.Device); ok && want.kbps > 0 && want.ifb == 0 {
			want.ifb = linkIndex(ifb)
			ifbs[ifb] = want.ifb
		}
		want.at = now
		next[address] = want
	}
	for address, previous := range r.shaped {
		if _, ok := desired[address]; ok {
			continue
		}
		if partial {
			next[address] = previous
			continue
		}
		if previous.kbps == 0 {
			continue
		}
		if err = Shape(previous.device, network, address, nil); err != nil {
			if first == nil {
				first = err
			}
			previous.kbps = -1
			next[address] = previous
		}
	}
	r.shaped = next
	return first
}

func (r *Running) sweepIngress(desired map[string]sessionPeer) error {
	keep := map[string]bool{"1": true}
	for address := range desired {
		if token, ok := classToken(address); ok {
			keep[token] = true
		}
	}
	for address := range r.shaped {
		if token, ok := classToken(address); ok {
			keep[token] = true
		}
	}
	for _, ifb := range []string{"ocsifb0", "iocstmp0"} {
		if out, err := linkCombined("link", "show", "dev", ifb); err != nil || !bytes.Contains(out, []byte(ifb)) {
			continue
		}
		classes, err := tcOutput("class", "show", "dev", ifb)
		if err != nil {
			return ErrDaemon
		}
		filters, err := tcOutput("filter", "show", "dev", ifb)
		if err != nil {
			return ErrDaemon
		}
		tokens := map[string]bool{}
		for _, line := range strings.Split(string(classes), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[0] == "class" && strings.HasPrefix(fields[2], "1:") {
				tokens[strings.TrimPrefix(fields[2], "1:")] = true
			}
		}
		fields := strings.Fields(string(filters))
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "classid" && strings.HasPrefix(fields[i+1], "1:") {
				tokens[strings.TrimPrefix(fields[i+1], "1:")] = true
			}
		}
		for token := range tokens {
			if keep[token] || hexToken(token) == 0 {
				continue
			}
			if err = runTCAllowMissing("filter", "del", "dev", ifb, "parent", "1:", "protocol", "ip", "pref", strconv.FormatUint(hexToken(token), 10)); err != nil {
				return err
			}
			if err = runTCAllowMissing("class", "del", "dev", ifb, "classid", "1:"+token); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *Running) userAddresses(name string) ([]sessionPeer, error) {
	out, err := r.userSessions(name)
	if err != nil {
		return nil, err
	}
	parsed, err := parseUserAddresses(out)
	if err != nil {
		return nil, err
	}
	return parsed[name], nil
}

func ensureSpeedRoot(device string) error {
	if !speedDevice("apocs0", device) && !speedDevice("ocstmp0", device) && device != "ocsifb0" && device != "iocstmp0" {
		return ErrInvalid
	}
	out, err := tcOutput("qdisc", "show", "dev", device)
	if err != nil {
		return ErrDaemon
	}
	if !bytes.Contains(out, []byte("qdisc htb 1:")) {
		if err = runTC("qdisc", "replace", "dev", device, "root", "handle", "1:", "htb", "default", "1", "r2q", "10", "direct_qlen", "64"); err != nil {
			return err
		}
	}
	return runTC("class", "replace", "dev", device, "parent", "1:", "classid", "1:1", "htb", "rate", "10gbit", "ceil", "10gbit", "burst", "1600", "cburst", "1600", "quantum", "1514")
}

func clearShape(device, token string) error {
	pref := strconv.FormatUint(hexToken(token), 10)
	if err := runTCAllowMissing("filter", "del", "dev", device, "parent", "1:", "protocol", "ip", "pref", pref); err != nil {
		return err
	}
	return runTCAllowMissing("class", "del", "dev", device, "classid", "1:"+token)
}

func hexToken(token string) uint64 {
	value, err := strconv.ParseUint(token, 16, 16)
	if err != nil {
		return 0
	}
	return value
}

func runTC(args ...string) error {
	_, err := tcOutput(args...)
	if err != nil {
		return ErrDaemon
	}
	return nil
}

func runTCAllowMissing(args ...string) error {
	out, err := tcCombined(args...)
	if err == nil {
		return nil
	}
	text := string(out)
	if strings.Contains(text, "No such") || strings.Contains(text, "Cannot find") || strings.Contains(text, "Invalid handle") || strings.Contains(text, "not found") {
		return nil
	}
	return ErrDaemon
}

func tcOutput(args ...string) ([]byte, error) {
	out, err := tcCombined(args...)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func runLink(args ...string) error {
	_, err := linkCombined(args...)
	if err != nil {
		return ErrDaemon
	}
	return nil
}

var tcCombined = func(args ...string) ([]byte, error) {
	cmd := exec.Command("tc", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	return cmd.CombinedOutput()
}

var linkCombined = func(args ...string) ([]byte, error) {
	cmd := exec.Command("ip", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	return cmd.CombinedOutput()
}

const shapeRefresh = 5 * time.Minute

type shapedSession struct {
	device   string
	kbps     int64
	dev, ifb int
	at       time.Time
}

func kbpsValue(rate *int64) int64 {
	if rate == nil {
		return 0
	}
	return *rate
}

func linkIndex(name string) int {
	body, err := os.ReadFile("/sys/class/net/" + name + "/ifindex")
	if err != nil {
		return 0
	}
	index, err := strconv.Atoi(strings.TrimSpace(string(body)))
	if err != nil || index < 1 {
		return 0
	}
	return index
}
