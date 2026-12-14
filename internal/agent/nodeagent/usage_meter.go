package nodeagent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"apadana.local/apadana/internal/domain/vpnpool"

	"apadana.local/apadana/internal/domain/command"
)

type counterSample struct {
	User     string
	Owner    string
	Session  string
	Upload   int64
	Download int64
	Epoch    int64
	Final    bool
	Life     string
}

type sessionMeter struct {
	Upload   int64  `json:"upload"`
	Download int64  `json:"download"`
	Epoch    int64  `json:"epoch,omitempty"`
	Ended    int64  `json:"ended,omitempty"`
	Life     string `json:"life,omitempty"`
	Owner    string `json:"owner,omitempty"`
}

const endedKeep = 600

type userMeter struct {
	Upload   int64                   `json:"upload"`
	Download int64                   `json:"download"`
	Sessions map[string]sessionMeter `json:"sessions"`
}

type usageLedger struct {
	Users          map[string]userMeter           `json:"users"`
	Epoch          string                         `json:"epoch,omitempty"`
	Protocols      map[string]map[string][2]int64 `json:"protocols,omitempty"`
	ProtocolEpochs map[string]string              `json:"protocol_epochs,omitempty"`
}

func foldUsage(in usageLedger, samples []counterSample) usageLedger {
	return foldUsageAt(in, samples, time.Now().Unix())
}

func foldUsageAt(in usageLedger, samples []counterSample, now int64) usageLedger {
	out := usageLedger{
		Users:          make(map[string]userMeter, len(in.Users)),
		Epoch:          in.Epoch,
		Protocols:      make(map[string]map[string][2]int64, len(in.Protocols)),
		ProtocolEpochs: make(map[string]string, len(in.ProtocolEpochs)),
	}
	for id, usage := range in.Protocols {
		out.Protocols[id] = usage
	}
	for id, epoch := range in.ProtocolEpochs {
		out.ProtocolEpochs[id] = epoch
	}
	dirty := map[string]bool{}
	for name, user := range in.Users {
		next := userMeter{Upload: user.Upload, Download: user.Download, Sessions: map[string]sessionMeter{}}
		for id, meter := range user.Sessions {
			if meter.Ended > 0 && now-meter.Ended > endedKeep {
				continue
			}
			next.Sessions[id] = meter
		}
		out.Users[name] = next
	}
	for _, sample := range samples {
		if sample.User == "" || sample.Session == "" || sample.Upload < 0 || sample.Download < 0 {
			continue
		}
		user := out.Users[sample.User]
		if user.Sessions == nil {
			user.Sessions = map[string]sessionMeter{}
		}
		prev, seen := user.Sessions[sample.Session]
		if seen && sample.Life != "" && sample.Life != prev.Life && (prev.Life != "" || strings.HasPrefix(sample.Session, "wireguard:")) {
			prev, seen = sessionMeter{}, false
		}
		if prev.Ended > 0 || sample.Epoch < prev.Epoch {
			continue
		}
		ended := int64(0)
		if sample.Final {
			ended = now
		}
		life := prev.Life
		if sample.Life != "" {
			life = sample.Life
		}
		owner := prev.Owner
		if owner == "" {
			owner = sample.Owner
		}
		up, down := sample.Upload, sample.Download
		next := sessionMeter{Upload: sample.Upload, Download: sample.Download, Epoch: sample.Epoch, Ended: ended, Life: life, Owner: owner}
		switch {
		case !seen || sample.Epoch > prev.Epoch:
		case sample.Final:
			up, down = max(sample.Upload-prev.Upload, 0), max(sample.Download-prev.Download, 0)
			next.Upload, next.Download = max(sample.Upload, prev.Upload), max(sample.Download, prev.Download)
		default:
			up, down = counterGrow(prev.Upload, sample.Upload), counterGrow(prev.Download, sample.Download)
		}
		user.Upload += up
		user.Download += down
		user.Sessions[sample.Session] = next
		out.Users[sample.User] = user
		if proto := usageProtocol(sample.Session); command.ValidID(owner) && proto != "" && (up > 0 || down > 0) {
			if !dirty[owner] {
				fresh := make(map[string][2]int64, len(out.Protocols[owner])+1)
				for k, v := range out.Protocols[owner] {
					fresh[k] = v
				}
				out.Protocols[owner] = fresh
				dirty[owner] = true
			}
			current := out.Protocols[owner][proto]
			out.Protocols[owner][proto] = [2]int64{current[0] + up, current[1] + down}
		}
	}
	return out
}

func usageProtocol(session string) string {
	name, _, ok := strings.Cut(session, ":")
	if !ok {
		return ""
	}
	switch name {
	case "openvpn", "wireguard", "l2tp":
		return name
	case "anyconnect":
		return "ocserv"
	default:
		return ""
	}
}

func counterGrow(prev, next int64) int64 {
	if next >= prev {
		return next - prev
	}
	return next
}

func accessClosed(known bool, account desiredAccount) bool {
	if !known {
		return true
	}
	return !account.Open || account.VolumeRemaining == 0 || (account.ExpiryUnix > 0 && account.ExpiryUnix <= time.Now().Unix())
}

func wgDirections(received, sent int64) (int64, int64) {
	if received < 0 {
		received = 0
	}
	if sent < 0 {
		sent = 0
	}
	return received, sent
}

var usageState struct {
	sync.Mutex
	loaded bool
	ledger usageLedger
}

type userProtocolUsage struct {
	Epoch  string              `json:"epoch"`
	Counts map[string][2]int64 `json:"counts"`
}

type protocolUsageReport struct {
	Epoch string                       `json:"epoch"`
	Users map[string]userProtocolUsage `json:"users"`
}

type usageReport struct {
	Totals    map[string][2]int64
	Owners    map[string]string
	Protocols protocolUsageReport
}

func postedUsage(names []string) usageReport {
	return postedUsageWith(names, nil)
}

func postedUsageWith(names []string, reads *toolReads) usageReport {
	_ = absorbUsageWith(reads)
	owners := postedOwners()
	usageState.Lock()
	defer usageState.Unlock()
	ledger := usageState.ledger
	out := usageReport{
		Totals:    make(map[string][2]int64, len(names)),
		Owners:    owners,
		Protocols: protocolUsageReport{Epoch: ledger.Epoch, Users: map[string]userProtocolUsage{}},
	}
	for _, name := range names {
		user := ledger.Users[name]
		out.Totals[name] = [2]int64{user.Upload, user.Download}
		id := owners[name]
		if protocols := ledger.Protocols[id]; id != "" && len(protocols) > 0 {
			out.Protocols.Users[id] = userProtocolUsage{Epoch: ledger.ProtocolEpochs[id], Counts: protocols}
		}
	}
	return out
}

func rememberUsage(samples []counterSample) error {
	usageState.Lock()
	defer usageState.Unlock()
	owners := postedOwners()
	for i := range samples {
		samples[i].Owner = owners[samples[i].User]
	}
	path := filepath.Join(stateDir, "usage.json")
	if err := openUsageLedger(path); err != nil {
		return err
	}
	next := foldUsage(usageState.ledger, samples)
	if next.Epoch == "" {
		epoch, err := freshUsageEpoch()
		if err != nil {
			return err
		}
		next.Epoch = epoch
	}
	for id := range next.Protocols {
		if next.ProtocolEpochs[id] != "" {
			continue
		}
		epoch, err := freshUsageEpoch()
		if err != nil {
			return err
		}
		next.ProtocolEpochs[id] = epoch
	}
	return setUsageLedger(path, next)
}

func openUsageLedger(path string) error {
	if usageState.loaded {
		return nil
	}
	ledger, ok := loadLedger(path)
	if !ok {
		return os.ErrInvalid
	}
	usageState.ledger = ledger
	usageState.loaded = true
	return nil
}

func setUsageLedger(path string, next usageLedger) error {
	if err := saveLedger(path, next); err != nil {
		return err
	}
	usageState.ledger = next
	return nil
}

func freshUsageEpoch() (string, error) {
	var epoch [16]byte
	if _, err := rand.Read(epoch[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(epoch[:]), nil
}

func pruneInstalledProtocolUsage() error {
	usageState.Lock()
	defer usageState.Unlock()
	path := filepath.Join(stateDir, "usage.json")
	if err := openUsageLedger(path); err != nil {
		return err
	}
	next, changed := pruneProtocolUsage(usageState.ledger, postedOwners())
	if !changed {
		return nil
	}
	return setUsageLedger(path, next)
}

func pruneProtocolUsage(in usageLedger, owners map[string]string) (usageLedger, bool) {
	keep := make(map[string]bool, len(owners))
	for _, id := range owners {
		keep[id] = true
	}
	next := in
	changed := false
	markChange := func() {
		if !changed {
			next = foldUsage(in, nil)
			changed = true
		}
	}
	for id := range in.Protocols {
		if !keep[id] {
			markChange()
			delete(next.Protocols, id)
			delete(next.ProtocolEpochs, id)
		}
	}
	for name, user := range in.Users {
		for id, meter := range user.Sessions {
			if command.ValidID(meter.Owner) && !keep[meter.Owner] {
				markChange()
				if row, ok := next.Users[name].Sessions[id]; ok {
					row.Owner = "retired"
					next.Users[name].Sessions[id] = row
				}
			}
		}
	}
	return next, changed
}

func loadLedger(path string) (usageLedger, bool) {
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return usageLedger{Users: map[string]userMeter{}}, true
		}
		return usageLedger{}, false
	}
	if len(body) == 0 {
		return usageLedger{}, false
	}
	var stored usageLedger
	if json.Unmarshal(body, &stored) != nil || stored.Users == nil {
		return usageLedger{}, false
	}
	return stored, true
}

func saveLedger(path string, ledger usageLedger) error {
	if ledger.Users == nil {
		ledger.Users = map[string]userMeter{}
	}
	body, err := json.Marshal(ledger)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err = os.WriteFile(tmp, body, 0600); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

type rateBinding struct {
	Protocol string
	Dev      string
	IP       string
	User     string
	Kbps     int64
	Class    string
	Handle   string
	Burst    string
	Quantum  string
}

func planRates(previous, wanted []rateBinding, failed map[string]bool) []rateBinding {
	var keep []rateBinding
	seen := map[string]bool{}
	add := func(item rateBinding) {
		if item.Dev == "" || item.User == "" || item.Kbps <= 0 {
			return
		}
		key := item.Protocol + "\n" + item.Dev + "\n" + item.IP + "\n" + item.User
		if seen[key] {
			return
		}
		seen[key] = true
		if item.Class == "" {
			item.Class = classFromIP(item.IP)
		}
		if item.Class == "" {
			item.Class = classFromDev(item.Dev)
		}
		if item.Class == "" {
			return
		}
		if item.Handle == "" {
			if index, ok := vpnpool.HostIndex(item.IP); ok {
				item.Handle = strconv.FormatUint(uint64(index), 10)
			} else {
				item.Handle = filterHandle(item.User, item.Dev+"\n"+item.IP)
			}
		}
		if item.Burst == "" {
			item.Burst, item.Quantum = rateBurst(item.Kbps)
		}
		keep = append(keep, item)
	}
	for _, item := range previous {
		if failed[item.Protocol] {
			add(item)
		}
	}
	for _, item := range wanted {
		if !failed[item.Protocol] {
			add(item)
		}
	}
	return keep
}

func classFromDev(dev string) string {
	sum := sha256.Sum256([]byte("dev\n" + dev))
	n := int(sum[0])<<8 | int(sum[1])
	if n < 16 {
		n += 16
	}
	if n == 1 || n == 0xffff {
		n = 2
	}
	return strconv.FormatInt(int64(n), 16)
}

func classFromIP(ip string) string {
	index, ok := vpnpool.HostIndex(ip)
	if !ok {
		return ""
	}
	return strconv.FormatUint(uint64(index), 16)
}

func filterHandle(user, ip string) string {
	sum := sha256.Sum256([]byte(user + "\n" + ip))
	n := int(sum[0])<<8 | int(sum[1])
	if n < 16 {
		n += 16
	}
	return strconv.Itoa(n)
}

func rateBurst(kbps int64) (string, string) {
	if kbps > 0 && kbps < 122 {
		return "4kb", "1514"
	}
	return "128k", ""
}

func mergeLimit(held, next desiredAccount) desiredAccount {
	held.Open = next.Open
	held.SpeedKbps = next.SpeedKbps
	held.MaxConnections = next.MaxConnections
	held.ConnectionMode = next.ConnectionMode
	held.SessionsElsewhere = next.SessionsElsewhere
	held.VolumeRemaining = next.VolumeRemaining
	held.ExpiryUnix = next.ExpiryUnix
	held.WireGuardProfiles = next.WireGuardProfiles
	held.Protocols = append([]string(nil), next.Protocols...)
	return held
}

func droppedProtocols(before, after []string) []string {
	have := map[string]bool{}
	for _, name := range after {
		have[name] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, name := range before {
		if !have[name] && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

func openVPNMeterKey(token string, connected int64) string {
	return "openvpn:" + token + ":" + strconv.FormatInt(connected, 10)
}

func parseFinalCounter(body string) (counterSample, bool) {
	fields := strings.Fields(body)
	if len(fields) != 4 || !command.ValidLoginName(fields[0]) {
		return counterSample{}, false
	}
	protocol, id, ok := strings.Cut(fields[1], ":")
	if !ok || id == "" || len(fields[1]) > 96 {
		return counterSample{}, false
	}
	switch protocol {
	case "openvpn", "anyconnect", "l2tp":
	default:
		return counterSample{}, false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && c != 'x' && c != ':' {
			return counterSample{}, false
		}
	}
	up, upErr := strconv.ParseInt(fields[2], 10, 64)
	down, downErr := strconv.ParseInt(fields[3], 10, 64)
	if upErr != nil || downErr != nil || up < 0 || down < 0 {
		return counterSample{}, false
	}
	return counterSample{User: fields[0], Session: fields[1], Upload: up, Download: down, Final: true}, true
}
