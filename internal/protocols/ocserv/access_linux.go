//go:build linux

package ocserv

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"apadana.local/apadana/internal/platform/atomicfile"

	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/protocols/sessioncount"
)

func (r *Running) EnforceLimit(name string, limit Limit) (accounting.Sample, bool, error) {
	if r == nil || !privateDir(r.dir) || !command.ValidLoginName(name) {
		return accounting.Sample{}, false, ErrInvalid
	}
	if err := r.writeConnectionCap(name, limit.Connections); err != nil {
		return accounting.Sample{}, false, err
	}
	if err := r.reconcileSlots(name); err != nil {
		return accounting.Sample{}, false, err
	}
	live, err := r.liveUsage(name)
	if err != nil {
		return accounting.Sample{}, false, err
	}
	if err = absorbOcservFinal(r.dir, name, live); err != nil {
		return accounting.Sample{}, false, err
	}
	if err = foldEnded(r.dir, name, live, time.Now()); err != nil {
		return accounting.Sample{}, false, err
	}
	upload, download, err := projectUsage(r.dir, name, live)
	if err != nil {
		return accounting.Sample{}, false, err
	}
	closed, err := LimitClosed(limit, upload, download)
	if err != nil {
		return accounting.Sample{}, false, err
	}
	if !closed {
		held, heldErr := clientHeld(r.dir, name)
		if heldErr != nil {
			return accounting.Sample{}, false, heldErr
		}
		if held {
			if err = releaseClient(r.dir, name); err != nil {
				return accounting.Sample{}, false, err
			}
		}

		if len(live) > 0 {
			if _, err = commitUsage(r.dir, name, live); err != nil {
				return accounting.Sample{}, false, err
			}
		}
		sample, ok, err := recordedSample(r.dir, name)
		if err != nil || !ok {
			return accounting.Sample{}, false, err
		}
		return sample, false, nil
	}
	sample, err := commitUsage(r.dir, name, live)
	if err != nil {
		return accounting.Sample{}, false, err
	}
	if err = holdClient(r.dir, name); err != nil {
		return accounting.Sample{}, false, err
	}
	if err = r.disconnect(name); err != nil {
		return accounting.Sample{}, false, err
	}
	return sample, true, nil
}

func connectScript(dir string) ([]byte, error) {
	if !privateDir(dir) || bytes.Contains([]byte(dir), []byte("'")) {
		return nil, ErrInvalid
	}
	return connectScriptBody(dir), nil
}

func connectScriptBody(dir string) []byte {
	held := dir + "/held"
	return []byte(`#!/bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
name=${USERNAME-}
[ -n "$name" ] || exit 1
if [ -f '` + held + `' ] && grep -F -x -q -- "$name" '` + held + `'; then
exit 1
fi
case "$name" in
*[!A-Za-z0-9_-]*|?|??) exit 0 ;;
esac
capfile='` + dir + `/caps/'"$name"
id=${ID-}
live='` + dir + `/live/'"$name"
record_live() {
mkdir -p "$live" &&
printf '%s\n' "$id" > "$live/$id" &&
chmod 0600 "$live/$id"
}
if [ ! -f "$capfile" ]; then
case "$id" in
''|*[!0-9]*) exit 0 ;;
esac
record_live || true
exit 0
fi
cap=$(tr -cd 0123456789 < "$capfile")
case "$cap" in
''|*[!0-9]*|0*) exit 0 ;;
esac
case "$id" in
''|*[!0-9]*) exit 1 ;;
esac
mkdir -p "$live" /var/lib/apadana/local-node
exec 8>/var/lib/apadana/local-node/session.lock
flock -w 3 8
exec 9>'` + dir + `/live.lock'
flock -w 3 9
n=0
for slot in "$live"/*; do
[ -f "$slot" ] || continue
slotid=$(basename -- "$slot")
if [ "$slotid" = "$id" ]; then
continue
fi
n=$((n+1))
done
` + sessioncount.ExtraShell("ocserv") + `if [ "$n" -ge "$cap" ]; then
exit 1
fi
panel=/opt/apadana/bin/apadana-panel
cfg=/etc/apadana/panel-api.json
if [ ! -x "$panel" ] || [ ! -f "$cfg" ]; then
exit 1
fi
status=0
runuser -u apadana -- "$panel" seat hold --config "$cfg" "$name" anyconnect "$id" || status=$?
if [ "$status" -ne 0 ]; then
exit 1
fi
record_live
exit 0
`)
}

func disconnectScriptBody(dir string) []byte {
	return []byte("#!/bin/sh\nset -eu\nname=${USERNAME-}\nid=${ID-}\ncase \"$name\" in\n*[!A-Za-z0-9_-]*|\"\"|?|??) exit 0 ;;\nesac\ncase \"$id\" in\n*[!0-9]*|\"\") exit 0 ;;\nesac\nlive='" + dir + "/live/'\"$name/$id\"\nexec 9>'" + dir + "/live.lock'\nflock -w 3 9\nup=${STATS_BYTES_IN-}\ndown=${STATS_BYTES_OUT-}\ncase \"$up\" in ''|*[!0-9]*) up= ;; esac\ncase \"$down\" in ''|*[!0-9]*) down= ;; esac\nif [ -f \"$live\" ] && [ -n \"$up\" ] && [ -n \"$down\" ]; then\nmkdir -p '" + dir + "/final/'\"$name\"\nprintf '%s %s %s\\n' \"$id\" \"$up\" \"$down\" > '" + dir + "/final/'\"$name/.$id\"\nchmod 0600 '" + dir + "/final/'\"$name/.$id\"\nmv -f '" + dir + "/final/'\"$name/.$id\" '" + dir + "/final/'\"$name/$id\"\nfi\nrm -f \"$live\"\nflock -u 9\nexec 9>&-\nif [ -x /opt/apadana/bin/apadana-panel ] && [ -f /etc/apadana/panel-api.json ]; then\nrunuser -u apadana -- /opt/apadana/bin/apadana-panel seat drop --config /etc/apadana/panel-api.json \"$name\" anyconnect \"$id\" || true\nfi\nexit 0\n")
}

func (r *Running) writeConnectionCap(name string, cap *int64) error {
	if !command.ValidLoginName(name) || cap != nil && *cap < 1 {
		return ErrInvalid
	}
	perUser := filepath.Join(r.dir, "per-user", name)
	if err := os.Remove(perUser); err != nil && !os.IsNotExist(err) {
		return ErrDaemon
	}
	path := filepath.Join(r.dir, "caps", name)
	if cap == nil {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return ErrDaemon
		}
		return nil
	}
	body := []byte(strconv.FormatInt(*cap, 10) + "\n")
	if current, err := os.ReadFile(path); err == nil && bytes.Equal(current, body) {
		return nil
	}
	if err := os.MkdirAll(filepath.Join(r.dir, "caps"), 0700); err != nil {
		return ErrDaemon
	}
	return atomicfile.Write(path, body, 0600)
}

func (r *Running) reconcileSlots(name string) error {
	if !command.ValidLoginName(name) {
		return ErrInvalid
	}
	rows, err := r.liveUsage(name)
	if err != nil {
		return err
	}
	live := make(map[string]bool, len(rows))
	for _, row := range rows {
		live[row.id] = true
	}
	dir := filepath.Join(r.dir, "live", name)
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return ErrDaemon
	}
	for _, entry := range entries {
		if live[entry.Name()] {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return ErrDaemon
		}
		if time.Since(info.ModTime()) < 15*time.Second {
			continue
		}
		if err = os.Remove(filepath.Join(dir, entry.Name())); err != nil && !os.IsNotExist(err) {
			return ErrDaemon
		}
	}
	return nil
}

func (r *Running) liveUsage(name string) ([]usageRow, error) {
	out, err := r.userSessions(name)
	if err != nil {
		return nil, err
	}
	if absentSession(out) {
		return nil, nil
	}
	return parseSessions(out, name)
}

func (r *Running) userSessions(name string) ([]byte, error) {
	r.usersMu.Lock()
	defer r.usersMu.Unlock()
	if r.usersAt.IsZero() || time.Since(r.usersAt) > time.Second {
		out, err := r.occtl(true, "show", "users")
		if err != nil && !absentSession(out) {
			return nil, ErrDaemon
		}
		var rows []map[string]any
		trimmed := bytes.TrimSpace(out)
		if len(trimmed) > 0 && !absentSession(trimmed) {
			decoder := json.NewDecoder(bytes.NewReader(trimmed))
			decoder.UseNumber()
			if decoder.Decode(&rows) != nil {
				return nil, ErrDaemon
			}
		}
		r.users = map[string][]map[string]any{}
		for _, row := range rows {
			user, _ := row["Username"].(string)
			if user != "" {
				r.users[user] = append(r.users[user], row)
			}
		}
		r.usersAt = time.Now()
	}
	rows := r.users[name]
	if len(rows) == 0 {
		return []byte("[]"), nil
	}
	return json.Marshal(rows)
}

func (r *Running) forgetUsers() {
	r.usersMu.Lock()
	r.usersAt = time.Time{}
	r.usersMu.Unlock()
}

func (r *Running) disconnect(name string) error {
	out, err := r.occtl(false, "disconnect", "user", name)
	r.forgetUsers()
	if err == nil || bytes.Contains(out, []byte("user or ID not found")) {
		return nil
	}
	// Some occtl versions report a generic nonzero exit for absent users.
	// A fresh daemon listing is the confirmation, even when the message varies.
	if present, readErr := r.sessionPresent(name); readErr == nil && !present {
		return nil
	}
	return ErrDaemon
}

// RetireLogin removes name-keyed state after the login has been unpublished.
func (r *Running) RetireLogin(name string) error {
	if r == nil || !privateDir(r.dir) || !command.ValidLoginName(name) {
		return ErrInvalid
	}
	if err := holdClient(r.dir, name); err != nil {
		return err
	}
	if err := r.disconnect(name); err != nil {
		return err
	}
	if present, err := r.sessionPresent(name); err != nil || present {
		return ErrDaemon
	}
	lock, err := os.OpenFile(filepath.Join(r.dir, "live.lock"), os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	seq, rows, err := loadUsage(r.dir)
	if err != nil {
		return err
	}
	delete(seq, name)
	rows = slices.DeleteFunc(rows, func(row usageRow) bool { return row.name == name })
	if err = saveUsage(r.dir, seq, rows); err != nil {
		return err
	}
	for _, directory := range []string{"final", "live"} {
		if err = os.RemoveAll(filepath.Join(r.dir, directory, name)); err != nil {
			return err
		}
	}
	if err = r.writeConnectionCap(name, nil); err != nil {
		return err
	}
	return releaseClient(r.dir, name)
}

func (r *Running) sessionPresent(name string) (bool, error) {
	rows, err := r.liveUsage(name)
	if err != nil {
		return false, err
	}
	return len(rows) > 0, nil
}

func (r *Running) occtl(jsonOut bool, args ...string) ([]byte, error) {
	base := []string{"-n", "-s", filepath.Join(r.dir, "occtl.sock")}
	if jsonOut {
		base = append([]string{"-j"}, base...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "occtl", append(base, args...)...)
	cmd.WaitDelay = 200 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return cmd.Process.Kill()
	}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	return cmd.CombinedOutput()
}

func absentSession(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if bytes.Contains(trimmed, []byte("user or ID not found")) || bytes.Equal(trimmed, []byte("[]")) {
		return true
	}
	var list []json.RawMessage
	return json.Unmarshal(trimmed, &list) == nil && len(list) == 0
}

func parseSessions(body []byte, name string) ([]usageRow, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 || bytes.Equal(body, []byte("[]")) || bytes.Equal(body, []byte("{}")) {
		return nil, nil
	}
	var decoded any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&decoded); err != nil {
		return nil, ErrDaemon
	}
	switch item := decoded.(type) {
	case map[string]any:
		row, ok, err := oneSession(item, name)
		if err != nil || !ok {
			return nil, err
		}
		return []usageRow{row}, nil
	case []any:
		rows := make([]usageRow, 0, len(item))
		for _, raw := range item {
			object, ok := raw.(map[string]any)
			if !ok {
				return nil, ErrDaemon
			}
			row, keep, err := oneSession(object, name)
			if err != nil {
				return nil, err
			}
			if keep {
				rows = append(rows, row)
			}
		}
		return rows, nil
	default:
		return nil, ErrDaemon
	}
}

func oneSession(object map[string]any, name string) (usageRow, bool, error) {
	user, _ := object["Username"].(string)
	if user == "" {
		return usageRow{}, false, nil
	}
	if user != name {
		return usageRow{}, false, ErrDaemon
	}
	id, ok := asCounter(object["ID"])
	if !ok || !canonicalID(strconv.FormatInt(id, 10)) {
		return usageRow{}, false, ErrDaemon
	}
	upload, ok := asCounter(object["RX"])
	if !ok {
		return usageRow{}, false, ErrDaemon
	}
	download, ok := asCounter(object["TX"])
	if !ok {
		return usageRow{}, false, ErrDaemon
	}
	return usageRow{name: name, id: strconv.FormatInt(id, 10), upload: upload, download: download}, true, nil
}

func asCounter(value any) (int64, bool) {
	switch item := value.(type) {
	case json.Number:
		parsed, err := item.Int64()
		return parsed, err == nil && parsed >= 0
	case string:
		parsed, err := parseCounter(item)
		return parsed, err == nil
	default:
		return 0, false
	}
}

func writeConnectScript(dir string) error {
	body, err := connectScript(dir)
	if err != nil {
		return err
	}
	down := disconnectScriptBody(dir)
	if scriptMatches(filepath.Join(dir, "connect"), body) && scriptMatches(filepath.Join(dir, "disconnect"), down) {
		return nil
	}
	path := filepath.Join(dir, "connect")
	if err = os.WriteFile(path, body, 0700); err != nil {
		return ErrDaemon
	}
	stored, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(stored, body) {
		return ErrDaemon
	}
	downPath := filepath.Join(dir, "disconnect")
	if err = os.WriteFile(downPath, down, 0700); err != nil {
		return ErrDaemon
	}
	stored, err = os.ReadFile(downPath)
	if err != nil || !bytes.Equal(stored, down) {
		return ErrDaemon
	}
	return nil
}

func scriptMatches(path string, body []byte) bool {
	stored, err := os.ReadFile(path)
	return err == nil && bytes.Equal(stored, body)
}
