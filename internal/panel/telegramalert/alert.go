package telegramalert

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"apadana.local/apadana/internal/panel/panelsettings"
)

type ExpiredEntry struct {
	Username string
	Reason   string
	Detail   string
	Owner    string
}

type Keeper interface {
	Claim(key string, until time.Time) bool
	Drop(key string)
}

type Sender struct {
	Read   func() panelsettings.Values
	Send   func(token, chat, text string) error
	Keep   Keeper
	mu     sync.Mutex
	seen   map[string]time.Time
	counts map[string]int
}

func (s *Sender) NodeOffline(id int64, name, region, address string) {
	body := "Node: " + fallback(name, itoa(id)) + "\nNode ID: " + itoa(id)
	if strings.TrimSpace(region) != "" {
		body += "\nRegion: " + strings.TrimSpace(region)
	}
	if strings.TrimSpace(address) != "" {
		body += "\nEndpoint: " + strings.TrimSpace(address)
	}
	s.send("node", "node_offline:"+itoa(id), 30*time.Minute, "critical", "node_offline", "Node is offline", body)
}

func (s *Sender) NodeRecovered(id int64, name, state string) {
	s.forget("node_offline:" + itoa(id))
	s.forget("node_degraded:" + itoa(id))
	s.send("node", "node_recovered:"+itoa(id), 5*time.Minute, "resolved", "node_recovered", "Node is healthy again", "Node: "+fallback(name, itoa(id))+"\nNode ID: "+itoa(id)+"\nState: "+fallback(state, "active"))
}

func (s *Sender) LoginWrongDomain(username, host, ip string) {
	who := strings.ToLower(strings.TrimSpace(username))
	s.send("login", "login_wrong_domain:"+who+":"+strings.ToLower(strings.TrimSpace(host)), 30*time.Minute, "critical", "login_wrong_domain", "Sign-in blocked on the wrong domain", "Account: "+fallback(username, "unknown")+"\nDomain used: "+fallback(host, "unknown")+"\nIP: "+fallback(ip, "unknown"))
}

func (s *Sender) LoginFail(username, ip, reason string) {
	who := strings.ToLower(strings.TrimSpace(username))
	if who == "" {
		who = "unknown"
	}
	count := s.bump("login_fail:"+who, 10*time.Minute)
	if count < 3 {
		return
	}
	s.send("login", "login_failed:"+who, 30*time.Minute, "warning", "login_failed", "Repeated failed sign-in attempts", "Account: "+fallback(username, "unknown")+"\nAttempts: "+itoa(int64(count))+" in 10 min\nIP: "+fallback(ip, "unknown")+"\nLast reason: "+fallback(reason, "rejected"))
}

func (s *Sender) LoginOK(username, ip string) {
	who := strings.ToLower(strings.TrimSpace(username))
	s.forget("login_fail:" + who)
	if ip == "" {
		return
	}
	s.send("login", "login_ip_seen:"+who+":"+ip, 30*24*time.Hour, "info", "login_new_ip", "Sign-in from a new IP address", "Account: "+fallback(username, "unknown")+"\nIP: "+ip)
}

func (s *Sender) LoginLocked(username, ip string, seconds int64) {
	who := strings.ToLower(strings.TrimSpace(username))
	s.send("login", "login_locked:"+who, 30*time.Minute, "critical", "login_locked", "Sign-in temporarily locked (too many attempts)", "Account: "+fallback(username, "unknown")+"\nIP: "+fallback(ip, "unknown")+"\nLocked for: "+itoa(seconds)+"s")
}

func (s *Sender) System(event, title, detail string) {
	s.send("system", "system:"+event, 30*time.Minute, "critical", event, title, detail)
}

func (s *Sender) UsersExpired(entries []ExpiredEntry) {
	if len(entries) == 0 {
		return
	}
	listed := entries
	if len(listed) > 15 {
		listed = listed[:15]
	}
	body := ""
	names := make([]string, 0, len(listed))
	for _, entry := range listed {
		parts := make([]string, 0, 4)
		if entry.Username != "" {
			parts = append(parts, entry.Username)
		}
		if entry.Reason != "" {
			parts = append(parts, entry.Reason)
		}
		if entry.Detail != "" {
			parts = append(parts, entry.Detail)
		}
		if entry.Owner != "" {
			parts = append(parts, "owner: "+entry.Owner)
		}
		body += "• " + strings.Join(parts, " — ") + "\n"
		names = append(names, entry.Username)
	}
	if len(entries) > len(listed) {
		body += "… and " + itoa(int64(len(entries)-len(listed))) + " more\n"
	}
	sort.Strings(names)
	title := "Account expired and disabled"
	if len(entries) != 1 {
		title = itoa(int64(len(entries))) + " accounts expired and disabled"
	}
	s.send("user", "user_expired:"+strings.Join(names, "|"), time.Minute, "warning", "user_expired", title, body)
}

func (s *Sender) DataLimit(username, used, limit, owner string) {
	body := "Username: " + username + "\nReason: data limit reached\nUsage: " + used + " of " + limit
	if owner != "" {
		body += "\nOwner: " + owner
	}
	s.send("user", "user_data_limit:"+strings.ToLower(username), 6*time.Hour, "warning", "user_data_limit", "Account disabled — data limit reached", body)
}

func (s *Sender) ResellerExpired(username string, at time.Time) {
	body := "Reseller: " + username
	if !at.IsZero() {
		zone := ""
		if s != nil && s.Read != nil {
			zone = s.Read().Timezone
		}
		body += "\nExpired: " + panelsettings.AlertTime(zone, at)
	}
	s.send("user", "reseller_expired:"+strings.ToLower(username), 24*time.Hour, "warning", "reseller_expired", "Reseller account expired and suspended", body)
}

func (s *Sender) NodeDegraded(id int64, name string, units []string) {
	if len(units) > 6 {
		units = units[:6]
	}
	body := "Node: " + fallback(name, itoa(id)) + "\nNode ID: " + itoa(id)
	if len(units) > 0 {
		body += "\nNot running: " + strings.Join(units, ", ")
	}
	s.send("node", "node_degraded:"+itoa(id), 30*time.Minute, "warning", "node_degraded", "Node is degraded — a VPN service is not running", body)
}

func (s *Sender) ServiceUnhealthy(id, unit, status string) {
	s.send("system", "service_unhealthy:"+id, 30*time.Minute, "critical", "service_unhealthy", "VPN service is not healthy", "Service: "+id+"\nUnit: "+unit+"\nState: "+status)
}

func (s *Sender) ServiceRecovered(id, unit string) {
	s.forget("service_unhealthy:" + id)
	s.send("system", "service_recovered:"+id, 5*time.Minute, "resolved", "service_recovered", "VPN service recovered", "Service: "+id+"\nUnit: "+unit)
}

func (s *Sender) send(category, key string, wait time.Duration, severity, event, title, body string) {
	if s == nil || s.Read == nil || s.Send == nil || s.held(key, wait) {
		return
	}
	values := s.Read()
	if !values.TgEnabled || values.TgToken == "" || values.TgChat == "" || !categoryOn(values, category) {
		s.forget(key)
		return
	}
	if err := s.Send(values.TgToken, values.TgChat, panelsettings.FormatAlert(values.BrandName, values.Timezone, severity, event, title, body)); err != nil {
		s.forget(key)
	}
}

func categoryOn(values panelsettings.Values, category string) bool {
	switch category {
	case "node":
		return values.TgNode
	case "login":
		return values.TgLogin
	case "system":
		return values.TgSystem
	case "user":
		return values.TgExpired
	default:
		return false
	}
}

func (s *Sender) held(key string, wait time.Duration) bool {
	if s.marked(key, wait) {
		return true
	}
	if s.Keep != nil && !s.Keep.Claim(key, time.Now().Add(wait)) {
		s.mark(key)
		return true
	}
	s.mark(key)
	return false
}

func (s *Sender) marked(key string, wait time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune()
	seen, ok := s.seen[key]
	return ok && time.Since(seen) < wait
}

func (s *Sender) mark(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen = map[string]time.Time{}
	}
	s.seen[key] = time.Now()
}

func (s *Sender) prune() {
	if s.seen == nil {
		s.seen = map[string]time.Time{}
	}
	now := time.Now()
	for name, seen := range s.seen {
		if now.Sub(seen) > 31*24*time.Hour {
			delete(s.seen, name)
		}
	}
}

func (s *Sender) forget(key string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.seen, key)
	delete(s.counts, key)
	keep := s.Keep
	s.mu.Unlock()
	if keep != nil {
		keep.Drop(key)
	}
}

func (s *Sender) bump(key string, wait time.Duration) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen = map[string]time.Time{}
	}
	if s.counts == nil {
		s.counts = map[string]int{}
	}
	now := time.Now()
	when, ok := s.seen[key]
	count := 1
	if ok && now.Sub(when) < wait {
		count = s.counts[key] + 1
	}
	s.seen[key] = now
	s.counts[key] = count
	return count
}

func fallback(value, other string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return other
	}
	return value
}

func itoa(n int64) string {
	return strconvFormat(n)
}

func FormatBytes(value int64) string {
	if value < 0 {
		value = -value
	}
	if value >= 1000000000 {
		return fmt.Sprintf("%.2f GB", float64(value)/1000000000)
	}
	return fmt.Sprintf("%.2f MB", float64(value)/1000000)
}
