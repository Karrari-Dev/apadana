package l2tp

import (
	"sync"
	"time"
)

const foldID = "0"

const foldGrace = 5 * time.Minute

var endedCalls = struct {
	sync.Mutex
	seen map[string]map[string]time.Time
}{seen: map[string]map[string]time.Time{}}

func foldEnded(rows []usageRow, name string, live []usageRow, now time.Time) ([]usageRow, error) {
	alive := make(map[string]bool, len(live))
	for _, row := range live {
		alive[row.id] = true
	}
	endedCalls.Lock()
	for login, ids := range endedCalls.seen {
		for id, first := range ids {
			if now.Sub(first) > time.Hour {
				delete(ids, id)
			}
		}
		if len(ids) == 0 {
			delete(endedCalls.seen, login)
		}
	}
	before := endedCalls.seen[name]
	current := map[string]time.Time{}
	ready := map[string]bool{}
	for _, row := range rows {
		if row.name != name || row.id == foldID || alive[row.id] {
			continue
		}
		first, ok := before[row.id]
		if !ok {
			first = now
		}
		current[row.id] = first
		if now.Sub(first) >= foldGrace {
			ready[row.id] = true
		}
	}
	if len(current) == 0 {
		delete(endedCalls.seen, name)
	} else {
		endedCalls.seen[name] = current
	}
	endedCalls.Unlock()
	if len(ready) == 0 {
		return rows, nil
	}
	out := make([]usageRow, 0, len(rows))
	fold := -1
	var up, down, seq int64
	for _, row := range rows {
		if row.name == name && row.seq > seq {
			seq = row.seq
		}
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
		out = append(out, usageRow{name: name, id: foldID, seq: max(seq, 1)})
		fold = len(out) - 1
	}
	var err error
	if out[fold].upload, err = addUsage(out[fold].upload, up); err != nil {
		return nil, err
	}
	if out[fold].download, err = addUsage(out[fold].download, down); err != nil {
		return nil, err
	}
	endedCalls.Lock()
	for id := range ready {
		delete(endedCalls.seen[name], id)
	}
	endedCalls.Unlock()
	return out, nil
}
