//go:build linux

package openvpn

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/vpnpool"
)

func Shape(device, address string, kbps *int64) error {
	if err := validSpeedTarget(device, address, kbps); err != nil {
		return err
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

func ingressName(device string) (string, bool) {
	if strings.HasPrefix(device, "apd") || device == "apdwg0" {
		return "", false
	}
	if device == "apovpn0" {
		return "ovpifb0", true
	}
	if device == "apovpn1" {
		return "ovpifb1", true
	}
	if strings.HasPrefix(device, "ovtn") && len(device) <= 14 {
		return "i" + device, true
	}
	return "", false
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
	if strings.HasPrefix(name, "apd") || name == "apdwg0" || name == "apovpn0" || name == "apovpn1" {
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

func runLink(args ...string) error {
	_, err := linkCombined(args...)
	if err != nil {
		return ErrDaemon
	}
	return nil
}

var linkCombined = func(args ...string) ([]byte, error) {
	cmd := exec.Command("ip", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	return cmd.CombinedOutput()
}

func (r *Running) ApplySpeeds(limits []SpeedLimit) error {
	err := r.applySpeeds(limits, false)
	if sec := r.secondaryRunning(); sec != nil {
		if secErr := sec.applySpeeds(limits, false); err == nil {
			err = secErr
		}
	}
	return err
}

func (r *Running) MergeSpeeds(limits []SpeedLimit) error {
	err := r.applySpeeds(limits, true)
	if sec := r.secondaryRunning(); sec != nil {
		if secErr := sec.applySpeeds(limits, true); err == nil {
			err = secErr
		}
	}
	return err
}

func (r *Running) applySpeeds(limits []SpeedLimit, merge bool) error {
	if r == nil || len(limits) > 1<<16 {
		return ErrInvalid
	}
	rates := make(map[string]*int64, len(limits))
	for _, limit := range limits {
		if !command.ValidID(limit.Name) || limit.Kbps != nil && (*limit.Kbps < 0 || *limit.Kbps > 100000000) {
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
	body, err := r.status()
	if err != nil {
		return ErrDaemon
	}
	peers, err := parseStatusPeers(body)
	if err != nil {
		return err
	}
	r.shapedMu.Lock()
	defer r.shapedMu.Unlock()
	if merge {
		for name, rate := range r.rates {
			if _, listed := rates[name]; !listed {
				rates[name] = rate
			}
		}
	}
	desired := map[string]wantedPeer{}
	for _, peer := range peers {
		rate, ok := rates[peer.name]
		if !ok {
			continue
		}
		desired[peer.address] = wantedPeer{name: peer.name, rate: rate}
	}
	r.rates = rates
	if r.shaped == nil {
		r.shaped = map[string]shapedPeer{}
	}
	now := time.Now()
	installed, present := installedShapes(r.device)
	var first error
	for address, peer := range desired {
		want := shapedPeer{name: peer.name, kbps: kbpsValue(peer.rate)}
		if have, ok := r.shaped[address]; ok && have.name == want.name && have.kbps == want.kbps && shapeInPlace(address, want.kbps, installed, present) {
			continue
		}
		if err = Shape(r.device, address, peer.rate); err != nil {
			delete(r.shaped, address)
			if first == nil {
				first = err
			}
			continue
		}
		want.at = now
		r.shaped[address] = want
	}
	if merge {
		return first
	}
	for address, have := range r.shaped {
		if _, ok := desired[address]; ok {
			continue
		}
		if now.Sub(have.at) < freshShapeGrace {
			continue
		}
		if err = Shape(r.device, address, nil); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		delete(r.shaped, address)
	}
	if present[""] {
		return first
	}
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
	for token := range present {
		if keep[token] || hexToken(token) == 0 {
			continue
		}
		err = clearShape(r.device, token)
		if err == nil {
			err = clearIngress(r.device, token)
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}

func shapeInPlace(address string, kbps int64, installed map[string]int64, present map[string]bool) bool {
	token, ok := classToken(address)
	if !ok {
		return false
	}
	if kbps == 0 {
		return !present[token]
	}
	return installed[token] == kbps*1000
}

func installedShapes(device string) (map[string]int64, map[string]bool) {
	installed, present := map[string]int64{}, map[string]bool{}
	ifb, ok := ingressName(device)
	if !ok {
		return installed, present
	}
	var classes [2]map[string]int64
	var filters [2]map[string]bool
	for i, dev := range []string{device, ifb} {
		classOut, classErr := tcOutput("class", "show", "dev", dev)
		filterOut, filterErr := tcOutput("filter", "show", "dev", dev)
		if classErr != nil || filterErr != nil {
			return map[string]int64{}, map[string]bool{"": true}
		}
		classes[i], filters[i] = htbClassRates(string(classOut)), filterClasses(string(filterOut))
		for token := range classes[i] {
			present[token] = true
		}
		for token := range filters[i] {
			present[token] = true
		}
	}
	for token, rate := range classes[0] {
		if classes[1][token] == rate && filters[0][token] && filters[1][token] {
			installed[token] = rate
		}
	}
	return installed, present
}

func htbClassRates(text string) map[string]int64 {
	out := map[string]int64{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "class" || fields[1] != "htb" || !strings.HasPrefix(fields[2], "1:") {
			continue
		}
		for i := 3; i+1 < len(fields); i++ {
			if fields[i] == "rate" {
				out[strings.TrimPrefix(fields[2], "1:")] = tcBits(fields[i+1])
				break
			}
		}
	}
	return out
}

func filterClasses(text string) map[string]bool {
	out := map[string]bool{}
	fields := strings.Fields(text)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "classid" && strings.HasPrefix(fields[i+1], "1:") {
			out[strings.TrimPrefix(fields[i+1], "1:")] = true
		}
	}
	return out
}

func tcBits(value string) int64 {
	scale := int64(1)
	number := strings.ToLower(value)
	switch {
	case strings.HasSuffix(number, "gbit"):
		scale, number = 1000000000, strings.TrimSuffix(number, "gbit")
	case strings.HasSuffix(number, "mbit"):
		scale, number = 1000000, strings.TrimSuffix(number, "mbit")
	case strings.HasSuffix(number, "kbit"):
		scale, number = 1000, strings.TrimSuffix(number, "kbit")
	case strings.HasSuffix(number, "bit"):
		number = strings.TrimSuffix(number, "bit")
	default:
		return -1
	}
	parsed, err := strconv.ParseFloat(number, 64)
	if err != nil {
		return -1
	}
	return int64(parsed*float64(scale) + 0.5)
}

func (r *Running) ShapeFresh() error {
	if r == nil {
		return ErrInvalid
	}
	dir := filepath.Join(filepath.Dir(r.log), "fresh")
	info, err := os.Stat(dir)
	if err != nil {
		return nil
	}
	r.shapedMu.Lock()
	defer r.shapedMu.Unlock()
	if !info.ModTime().After(r.freshMark) || r.rates == nil {
		return nil
	}
	r.freshMark = info.ModTime()
	if r.shaped == nil {
		r.shaped = map[string]shapedPeer{}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var first error
	for _, entry := range entries {
		address := entry.Name()
		path := filepath.Join(dir, address)
		parsed := net.ParseIP(address)
		if entry.IsDir() || strings.HasPrefix(address, ".") {
			continue
		}
		stamp, statErr := entry.Info()
		if parsed == nil || parsed.To4() == nil || parsed.To4().String() != address || statErr != nil || time.Since(stamp.ModTime()) > freshShapeWindow {
			_ = os.Remove(path)
			continue
		}
		body, readErr := os.ReadFile(path)
		name := strings.TrimSpace(string(body))
		rate, known := r.rates[name]
		if readErr != nil || !known {
			continue
		}
		want := kbpsValue(rate)
		if have, ok := r.shaped[address]; ok && have.name == name && have.kbps == want {
			continue
		}
		targetDevice := r.device
		if vpnpool.Contains(vpnpool.PanelOpenVPNTCP, address) {
			sec := r.secondaryRunning()
			if sec == nil {
				continue
			}
			targetDevice = sec.device
		}
		if err = Shape(targetDevice, address, rate); err != nil {
			delete(r.shaped, address)
			if first == nil {
				first = err
			}
			continue
		}
		r.shaped[address] = shapedPeer{name: name, kbps: want, at: time.Now()}
	}
	return first
}

type wantedPeer struct {
	name string
	rate *int64
}

type shapedPeer struct {
	name string
	kbps int64
	at   time.Time
}

const (
	freshShapeGrace  = 10 * time.Second
	freshShapeWindow = 60 * time.Second
)

func kbpsValue(rate *int64) int64 {
	if rate == nil {
		return 0
	}
	return *rate
}

func ensureSpeedRoot(device string) error {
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

var tcCombined = func(args ...string) ([]byte, error) {
	cmd := exec.Command("tc", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	return cmd.CombinedOutput()
}
