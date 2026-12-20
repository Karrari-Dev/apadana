//go:build linux

package nodeagent

import (
	"apadana.local/apadana/internal/domain/vpnpool"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func tunnelRates(reads *toolReads, accounts []desiredAccount) ([]rateBinding, map[string]bool) {
	failed := map[string]bool{}
	var wanted []rateBinding
	peers, peerErr := loadPeers()
	if peerErr != nil {
		failed["wireguard"] = true
	}
	ovpnBody, ovpnErr := os.ReadFile(filepath.Join(stateDir, "openvpn", "status.log"))
	ovpnIPs := map[string][]string{}
	ovpnOK := false
	if ovpnErr == nil {
		ovpnIPs, ovpnOK = openVPNTunnelIPs(string(ovpnBody))
	} else {
		ovpnOK = os.IsNotExist(ovpnErr)
	}
	if !ovpnOK {
		failed["openvpn"] = true
	} else {
		addFreshOpenVPN(ovpnIPs)
	}
	ciscoOut, ciscoErr := reads.output(context.Background(), "occtl", "-n", "-s", ciscoControlSocket(), "--json", "show", "users")
	ciscoRows := []liveReport{}
	ciscoOK := false
	if ciscoErr == nil {
		var parsed bool
		ciscoRows, _, parsed = ciscoLive(string(ciscoOut))
		ciscoOK = parsed
	}
	if !ciscoOK {
		failed["anyconnect"] = true
	}
	l2tp, l2tpOK := l2tpDevices()
	if !l2tpOK {
		failed["l2tp"] = true
	}
	for _, account := range accounts {
		if !account.Open || account.SpeedKbps <= 0 || account.Username == "" {
			continue
		}
		if !failed["wireguard"] && has(account.Protocols, "wireguard") {
			for _, peer := range peers {
				if peer.User == account.Username && ipv4Text(peer.Address) {
					wanted = append(wanted, rateBinding{Protocol: "wireguard", Dev: "apnode0", IP: peer.Address, User: account.Username, Kbps: account.SpeedKbps})
				}
			}
		}
		if !failed["openvpn"] && has(account.Protocols, "openvpn") {
			for _, ip := range ovpnIPs[account.Username] {
				dev := "apnodeov0"
				if vpnpool.Contains(vpnpool.NodeOpenVPNTCP, ip) {
					dev = "apnodeov1"
				}
				wanted = append(wanted, rateBinding{Protocol: "openvpn", Dev: dev, IP: ip, User: account.Username, Kbps: account.SpeedKbps})
			}
		}
		if !failed["anyconnect"] && has(account.Protocols, "anyconnect") {
			for _, row := range ciscoRows {
				dev := tunnelDevice(row.Device, "apnodecs0")
				if row.Username == account.Username && ipv4Text(row.ClientIP) && dev != "" {
					wanted = append(wanted, rateBinding{Protocol: "anyconnect", Dev: dev, IP: row.ClientIP, User: account.Username, Kbps: account.SpeedKbps})
				}
			}
		}
		if !failed["l2tp"] && has(account.Protocols, "l2tp") {
			for _, dev := range l2tp[account.Username] {
				wanted = append(wanted, rateBinding{Protocol: "l2tp", Dev: dev, User: account.Username, Kbps: account.SpeedKbps})
			}
		}
	}
	return wanted, failed
}

func l2tpDevices() (map[string][]string, bool) {
	root := filepath.Join(stateDir, "l2tp", "live")
	users, err := os.ReadDir(root)
	if err != nil {
		return map[string][]string{}, os.IsNotExist(err)
	}
	out := map[string][]string{}
	for _, user := range users {
		if !user.IsDir() {
			continue
		}
		slots, err := os.ReadDir(filepath.Join(root, user.Name()))
		if err != nil {
			return nil, false
		}
		for _, slot := range slots {
			if slot.IsDir() {
				continue
			}
			dev, _, _, ok := l2tpDeviceCounters(filepath.Join(root, user.Name(), slot.Name()))
			if ok && dev != "" {
				out[user.Name()] = append(out[user.Name()], dev)
			}
		}
	}
	return out, true
}

func ipv4Text(ip string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	return parsed != nil && parsed.To4() != nil
}

func applyRatePlan(ctx context.Context, previous, next []rateBinding, delta bool) error {
	keep := map[string]rateBinding{}
	for _, item := range next {
		keep[rateKey(item)] = item
	}
	had := map[string]rateBinding{}
	if delta {
		for _, item := range previous {
			had[rateKey(item)] = item
		}
	}
	var clear, add bytes.Buffer
	touched := map[string]bool{}
	for _, item := range previous {
		if _, ok := keep[rateKey(item)]; ok {
			continue
		}
		touched[item.Dev+"\nh"+item.Handle] = true
		touched[item.Dev+"\nc"+item.Class] = true
		rateDeleteLines(&clear, item, true)
	}
	var first error
	rooted := map[string]error{}
	for _, item := range next {
		if same, ok := had[rateKey(item)]; ok && same == item && !touched[item.Dev+"\nh"+item.Handle] && !touched[item.Dev+"\nc"+item.Class] {
			continue
		}
		err, done := rooted[item.Dev]
		if !done {
			err = ensureRateRoot(ctx, item.Dev)
			rooted[item.Dev] = err
		}
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		rateDeleteLines(&clear, item, false)
		rateAddLines(&add, item)
	}
	if clear.Len() > 0 {
		_ = tcBatch(ctx, clear.Bytes(), true)
	}
	pruneRateIFBs(ctx)
	if add.Len() > 0 {
		if err := tcBatch(ctx, add.Bytes(), false); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func tcBatch(ctx context.Context, script []byte, force bool) error {
	args := []string{"-batch", "-"}
	if force {
		args = append([]string{"-force"}, args...)
	}
	_, err := rateTool(ctx, script, args...)
	return err
}

var rateTool = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "tc", args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

func sweepRates(ctx context.Context, next []rateBinding) error {
	keepClass, keepPrio := map[string]map[string]bool{}, map[string]map[string]bool{}
	devices := []string{"apnode0", ifbName("apnode0"), "apnodeov0", ifbName("apnodeov0"), "apnodeov1", ifbName("apnodeov1")}
	for _, item := range next {
		for _, dev := range []string{item.Dev, ifbName(item.Dev)} {
			if keepClass[dev] == nil {
				keepClass[dev], keepPrio[dev] = map[string]bool{}, map[string]bool{}
				devices = append(devices, dev)
			}
			keepClass[dev]["1:"+item.Class] = true
			keepPrio[dev][item.Handle] = true
		}
	}
	var script bytes.Buffer
	seen := map[string]bool{}
	for _, dev := range devices {
		if seen[dev] || dev == "" || strings.ContainsAny(dev, " /") {
			continue
		}
		seen[dev] = true
		classes, err := rateTool(ctx, nil, "class", "show", "dev", dev)
		if err != nil {
			continue
		}
		filters, err := rateTool(ctx, nil, "filter", "show", "dev", dev, "parent", "1:")
		if err != nil {
			return err
		}
		prios := map[string]bool{}
		fields := strings.Fields(string(filters))
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "pref" {
				prios[fields[i+1]] = true
			}
		}
		for _, prio := range sortedKeys(prios) {
			if !keepPrio[dev][prio] {
				fmt.Fprintf(&script, "filter del dev %s parent 1: protocol ip prio %s\n", dev, prio)
			}
		}
		for _, line := range strings.Split(string(classes), "\n") {
			f := strings.Fields(line)
			if len(f) < 3 || f[0] != "class" || f[1] != "htb" || f[2] == "1:1" || f[2] == "1:ffff" || keepClass[dev][f[2]] {
				continue
			}
			fmt.Fprintf(&script, "class del dev %s classid %s\n", dev, f[2])
		}
	}
	if script.Len() == 0 {
		return nil
	}
	return tcBatch(ctx, script.Bytes(), true)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func rateDeleteLines(w *bytes.Buffer, item rateBinding, class bool) {
	ifb := ifbName(item.Dev)
	fmt.Fprintf(w, "filter del dev %s parent 1: protocol ip prio %s\n", item.Dev, item.Handle)
	fmt.Fprintf(w, "filter del dev %s parent 1: protocol ip prio %s\n", ifb, item.Handle)
	if class && item.Class != "" && item.Dev != "" {
		fmt.Fprintf(w, "class del dev %s classid 1:%s\n", item.Dev, item.Class)
		fmt.Fprintf(w, "class del dev %s classid 1:%s\n", ifb, item.Class)
	}
}

func rateAddLines(w *bytes.Buffer, item rateBinding) {
	rate := fmt.Sprintf("%dkbit", item.Kbps)
	quantum := ""
	if item.Quantum != "" {
		quantum = " quantum " + item.Quantum
	}
	ifb := ifbName(item.Dev)
	match, upload := "match ip dst "+item.IP+"/32", "match ip src "+item.IP+"/32"
	if item.IP == "" {
		match, upload = "match u32 0 0", "match u32 0 0"
	}
	fmt.Fprintf(w, "class replace dev %s parent 1:1 classid 1:%s htb rate %s ceil %s burst %s%s\n", item.Dev, item.Class, rate, rate, item.Burst, quantum)
	fmt.Fprintf(w, "filter add dev %s parent 1: protocol ip prio %s u32 %s flowid 1:%s\n", item.Dev, item.Handle, match, item.Class)
	fmt.Fprintf(w, "class replace dev %s parent 1:1 classid 1:%s htb rate %s ceil %s burst %s%s\n", ifb, item.Class, rate, rate, item.Burst, quantum)
	fmt.Fprintf(w, "filter add dev %s parent 1: protocol ip prio %s u32 %s flowid 1:%s\n", ifb, item.Handle, upload, item.Class)
}

func ifbName(dev string) string {
	sum := sha256.Sum256([]byte(dev))
	return "apq" + hex.EncodeToString(sum[:5])
}

func ratesReady(items []rateBinding) bool {
	shown := map[string]map[string]int64{}
	for _, item := range items {
		if item.Dev == "" || item.Class == "" || strings.ContainsAny(item.Dev, " /") {
			return false
		}
		for _, dev := range []string{item.Dev, ifbName(item.Dev)} {
			classes, ok := shown[dev]
			if !ok {
				out, err := runReadCombined(context.Background(), "tc", "class", "show", "dev", dev)
				if err != nil {
					return false
				}
				classes = classRates(string(out))
				shown[dev] = classes
			}
			if classes["1:"+item.Class] != int64(item.Kbps)*1000 {
				return false
			}
		}
	}
	return true
}

func classRates(text string) map[string]int64 {
	out := map[string]int64{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "class" || fields[1] != "htb" {
			continue
		}
		for i := 3; i+1 < len(fields); i++ {
			if fields[i] == "rate" {
				out[fields[2]] = tcBits(fields[i+1])
				break
			}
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

func sameRates(left, right []rateBinding) bool {
	if len(left) != len(right) {
		return false
	}
	seen := map[string]rateBinding{}
	for _, item := range left {
		seen[rateKey(item)] = item
	}
	for _, item := range right {
		prev, ok := seen[rateKey(item)]
		if !ok || prev.Kbps != item.Kbps || prev.Class != item.Class || prev.Handle != item.Handle || prev.Burst != item.Burst || prev.Quantum != item.Quantum {
			return false
		}
	}
	return true
}

func rateKey(item rateBinding) string {
	return item.Protocol + "\n" + item.Dev + "\n" + item.IP + "\n" + item.User
}

func tunnelDevice(name, fallback string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		name = fallback
	}
	if len(name) == 0 || len(name) > 15 {
		return ""
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return ""
		}
	}
	return name
}

func ensureRateRoot(ctx context.Context, dev string) error {
	if dev == "" || strings.Contains(dev, "/") || strings.Contains(dev, " ") {
		return errString("tc device rejected")
	}
	_ = exec.CommandContext(ctx, "sysctl", "-w", "net.ipv4.conf."+dev+".rp_filter=2").Run()
	if err := rootOn(ctx, dev); err != nil {
		return err
	}
	ifb := ifbName(dev)
	if _, err := os.Stat("/sys/class/net/" + ifb); err != nil {
		if err = exec.CommandContext(ctx, "ip", "link", "add", "name", ifb, "type", "ifb").Run(); err != nil {
			return err
		}
	}
	_ = exec.CommandContext(ctx, "ip", "link", "set", "dev", ifb, "alias", "apadana-ifb:"+dev).Run()
	if err := exec.CommandContext(ctx, "ip", "link", "set", "dev", ifb, "up").Run(); err != nil {
		return err
	}
	if err := rootOn(ctx, ifb); err != nil {
		return err
	}
	filters, _ := exec.CommandContext(ctx, "tc", "filter", "show", "dev", dev, "parent", "ffff:").CombinedOutput()
	if bytes.Contains(filters, []byte("police")) || !bytes.Contains(filters, []byte("mirred")) || !bytes.Contains(filters, []byte(ifb)) {
		_ = exec.CommandContext(ctx, "tc", "qdisc", "del", "dev", dev, "ingress").Run()
		if err := exec.CommandContext(ctx, "tc", "qdisc", "add", "dev", dev, "handle", "ffff:", "ingress").Run(); err != nil {
			return err
		}
		if err := exec.CommandContext(ctx, "tc", "filter", "add", "dev", dev, "parent", "ffff:", "protocol", "ip", "pref", "1", "u32", "match", "u32", "0", "0", "action", "mirred", "egress", "redirect", "dev", ifb).Run(); err != nil {
			return err
		}
	}
	return nil
}

func rootOn(ctx context.Context, dev string) error {
	if err := installRateRoot(ctx, dev); err != nil {
		_ = exec.CommandContext(ctx, "tc", "qdisc", "del", "dev", dev, "root").Run()
		return installRateRoot(ctx, dev)
	}
	return nil
}

func pruneRateIFBs(ctx context.Context) {
	out, err := exec.CommandContext(ctx, "ip", "-o", "link", "show", "type", "ifb").Output()
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimSuffix(fields[1], ":")
		if !strings.HasPrefix(name, "apq") {
			continue
		}
		alias, err := os.ReadFile("/sys/class/net/" + name + "/ifalias")
		dev := strings.TrimPrefix(strings.TrimSpace(string(alias)), "apadana-ifb:")
		if err != nil || dev == "" || ifbName(dev) != name {
			continue
		}
		if _, err = os.Stat("/sys/class/net/" + dev); os.IsNotExist(err) {
			_ = exec.CommandContext(ctx, "ip", "link", "del", "dev", name).Run()
		}
	}
}

func installRateRoot(ctx context.Context, dev string) error {
	out, _ := exec.CommandContext(ctx, "tc", "qdisc", "show", "dev", dev).CombinedOutput()
	if !bytes.Contains(out, []byte("htb 1:")) {
		if exec.CommandContext(ctx, "tc", "qdisc", "add", "dev", dev, "root", "handle", "1:", "htb", "default", "ffff").Run() != nil {
			if err := exec.CommandContext(ctx, "tc", "qdisc", "replace", "dev", dev, "root", "handle", "1:", "htb", "default", "ffff").Run(); err != nil {
				return err
			}
		}
	}
	for _, classid := range []string{"1:1", "1:ffff"} {
		parent := "1:1"
		if classid == "1:1" {
			parent = "1:"
		}
		add := exec.CommandContext(ctx, "tc", "class", "add", "dev", dev, "parent", parent, "classid", classid, "htb", "rate", "10gbit", "ceil", "10gbit")
		if add.Run() != nil {
			if err := exec.CommandContext(ctx, "tc", "class", "change", "dev", dev, "classid", classid, "htb", "rate", "10gbit", "ceil", "10gbit").Run(); err != nil {
				return err
			}
		}
	}
	return nil
}
