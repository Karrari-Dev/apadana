package ocserv

import (
	"sync"
	"time"
)

const foldID = "0"

const foldGrace = 5 * time.Minute

var endedSessions = struct {
	sync.Mutex
	seen map[string]map[string]time.Time
}{seen: map[string]map[string]time.Time{}}

func foldReady(rows []usageRow, name string, live []usageRow, now time.Time) map[string]bool {
	alive := make(map[string]bool, len(live))
	for _, row := range live {
		alive[row.id] = true
	}
	endedSessions.Lock()
	defer endedSessions.Unlock()
	for login, ids := range endedSessions.seen {
		for id, first := range ids {
			if now.Sub(first) > time.Hour {
				delete(ids, id)
			}
		}
		if len(ids) == 0 {
			delete(endedSessions.seen, login)
		}
	}
	before := endedSessions.seen[name]
	current := map[string]time.Time{}
	ready := map[string]bool{}
	for _, row := range rows {
		if row.name != name || row.id == foldID {
			continue
		}
		if alive[row.id] {
			if _, ended := before[row.id]; ended {
				ready[row.id] = true
			}
			continue
		}
		first, ok := before[row.id]
		if !ok {
			first = now
		}
		if now.Sub(first) >= foldGrace {
			ready[row.id] = true
			continue
		}
		current[row.id] = first
	}
	if len(current) == 0 {
		delete(endedSessions.seen, name)
	} else {
		endedSessions.seen[name] = current
	}
	return ready
}

func foldRows(rows []usageRow, name string, ready map[string]bool) ([]usageRow, error) {
	out := make([]usageRow, 0, len(rows))
	fold := -1
	var up, down int64
	for _, row := range rows {
		if row.name == name && row.id == foldID {
			fold = len(out)
		}
		if row.name == name && ready[row.id] {
			var err error
			if up, err = addUsage(up, row.upload); err != nil {
				return nil, err
			}
			if down, err = addUsage(down, row.download); err != nil {
				return nil, err
			}
			continue
		}
		out = append(out, row)
	}
	if fold < 0 {
		out = append(out, usageRow{name: name, id: foldID})
		fold = len(out) - 1
	}
	var err error
	if out[fold].upload, err = addUsage(out[fold].upload, up); err != nil {
		return nil, err
	}
	if out[fold].download, err = addUsage(out[fold].download, down); err != nil {
		return nil, err
	}
	return out, nil
}

func foldEnded(dir, name string, live []usageRow, now time.Time) error {
	seq, rows, err := loadUsage(dir)
	if err != nil {
		return err
	}
	ready := foldReady(rows, name, live, now)
	if len(ready) == 0 {
		return nil
	}
	next, err := foldRows(rows, name, ready)
	if err != nil {
		return err
	}
	seq[name]++
	return saveUsage(dir, seq, next)
}
