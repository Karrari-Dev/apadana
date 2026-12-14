package protocolsettings

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

type PSKHost struct {
	NodeID int64  `json:"node_id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

type PSKProgress struct {
	ID           string    `json:"id"`
	Sequence     int       `json:"sequence"`
	OriginNodeID *int64    `json:"origin_node_id"`
	Status       string    `json:"status"`
	Total        int       `json:"total"`
	Applied      int       `json:"applied"`
	Pending      int       `json:"pending"`
	Failed       int       `json:"failed"`
	Superseded   int       `json:"superseded"`
	Skipped      int       `json:"skipped"`
	Hosts        []PSKHost `json:"hosts"`
}

type PSKNode struct {
	ID     int64
	Name   string
	Online bool
}

var PSKNodes func() []PSKNode

var PSKPanel func() (int64, string)

var EnqueuePSK func(nodeID int64, rotationID, key string) error

var pskState struct {
	sync.Mutex
	seq     int
	current *PSKProgress
	next    map[int64]time.Time
	tries   map[int64]int
}

func panelHost() (int64, string) {
	if PSKPanel != nil {
		id, name := PSKPanel()
		name = strings.TrimSpace(name)
		if id > 0 && name != "" {
			return id, name
		}
	}
	return 1, "Panel server"
}

func rotationHosts() []PSKHost {
	id, name := panelHost()
	hosts := []PSKHost{{NodeID: id, Name: name, Status: "applied"}}
	if PSKNodes == nil {
		return hosts
	}
	for _, node := range PSKNodes() {
		if node.ID == id {
			continue
		}
		hosts = append(hosts, PSKHost{NodeID: node.ID, Name: node.Name, Status: "pending"})
	}
	return hosts
}

func CurrentPSK() *PSKProgress {
	if pskPool != nil {
		return currentPSKDB()
	}
	pskState.Lock()
	defer pskState.Unlock()
	if pskState.current == nil {
		return nil
	}
	copy := *pskState.current
	copy.Hosts = append([]PSKHost(nil), pskState.current.Hosts...)
	return &copy
}

func BeginPSK() (*PSKProgress, error) {
	if pskPool != nil {
		return beginPSKDB()
	}
	pskState.Lock()
	defer pskState.Unlock()
	if pskState.current != nil && pskState.current.Status == "pending" {
		pskState.current.Status = "superseded"
	}
	pskState.seq++
	pskState.next = map[int64]time.Time{}
	pskState.tries = map[int64]int{}
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	hosts := rotationHosts()
	panelID, _ := panelHost()
	for i := range hosts {
		if hosts[i].NodeID == panelID {
			continue
		}
		pskState.next[hosts[i].NodeID] = time.Now()
	}
	progress := summarizePSK(hex.EncodeToString(raw[:]), pskState.seq, hosts)
	pskState.current = progress
	return progress, nil
}

func AdvancePSK() {
	if pskPool != nil {
		advancePSKDB()
		return
	}
	pskState.Lock()
	defer pskState.Unlock()
	if pskState.current == nil || PSKNodes == nil {
		return
	}
	online := map[int64]bool{}
	names := map[int64]string{}
	for _, node := range PSKNodes() {
		online[node.ID] = node.Online
		names[node.ID] = node.Name
	}
	changed := false
	for i := range pskState.current.Hosts {
		host := &pskState.current.Hosts[i]
		if host.Status != "pending" && host.Status != "failed" {
			continue
		}
		due := time.Now()
		if pskState.next != nil {
			if next, ok := pskState.next[host.NodeID]; ok {
				due = next
			}
		}
		if time.Now().Before(due) {
			continue
		}
		if host.Status == "pending" && online[host.NodeID] {
			continue
		}
		changed = true
		if pskState.tries == nil {
			pskState.tries = map[int64]int{}
		}
		pskState.tries[host.NodeID]++
		if host.Status == "pending" || host.Error == "" {
			host.Error = "offline"
		}
		host.Status = "failed"
		wait := 15 * time.Second
		for n := 1; n < pskState.tries[host.NodeID] && wait < 5*time.Minute; n++ {
			wait *= 2
		}
		if pskState.next == nil {
			pskState.next = map[int64]time.Time{}
		}
		pskState.next[host.NodeID] = time.Now().Add(wait)
		if names[host.NodeID] != "" {
			host.Name = names[host.NodeID]
		}
		if pskState.tries[host.NodeID] > 1 && EnqueuePSK != nil {
			key, _ := currentSharedKey()
			_ = EnqueuePSK(host.NodeID, pskState.current.ID, key)
		}
	}
	if changed {
		next := summarizePSK(pskState.current.ID, pskState.current.Sequence, pskState.current.Hosts)
		pskState.current = next
	}
}

func PublishSharedKey(key string) (*PSKProgress, error) {
	progress, err := BeginPSK()
	if AfterSharedKey != nil {
		id := ""
		if progress != nil {
			id = progress.ID
		}
		AfterSharedKey(strings.TrimSpace(key), id)
	}
	return progress, err
}

func noteRotation(result Result, progress *PSKProgress, err error) Result {
	if progress != nil {
		result.PSKRotationID = progress.ID
		result.PSKRotation = progress
		return result
	}
	if err != nil {
		result.Message = "the shared key was saved; the rotation was not recorded"
		result.FailedHosts = append(result.FailedHosts, "rotation")
	}
	return result
}

func NoteAppliedDetail(nodeID int64, rotationID, detail string) {
	NoteApplied(nodeID, rotationID)
	detail = strings.TrimSpace(detail)
	if detail == "" || rotationID == "" {
		return
	}
	if len(detail) > 200 {
		detail = detail[:200]
	}
	if pskPool != nil {
		noteAppliedDetailDB(nodeID, rotationID, detail)
		return
	}
	pskState.Lock()
	defer pskState.Unlock()
	if pskState.current == nil || pskState.current.ID != rotationID {
		return
	}
	for i := range pskState.current.Hosts {
		host := &pskState.current.Hosts[i]
		if host.NodeID == nodeID && host.Status == "applied" {
			host.Error = detail
		}
	}
}

func clipReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "node command failed"
	}
	if len(reason) > 200 {
		reason = reason[:200]
	}
	return reason
}

func NoteFailed(nodeID int64, rotationID, reason string) {
	if pskPool != nil {
		noteFailedDB(nodeID, rotationID, reason)
		return
	}
	pskState.Lock()
	defer pskState.Unlock()
	if rotationID == "" || pskState.current == nil || pskState.current.ID != rotationID {
		return
	}
	panelID, _ := panelHost()
	if nodeID == panelID {
		return
	}
	changed := false
	for i := range pskState.current.Hosts {
		host := &pskState.current.Hosts[i]
		if host.NodeID != nodeID || (host.Status != "pending" && host.Status != "failed") {
			continue
		}
		host.Status = "failed"
		host.Error = clipReason(reason)
		if pskState.tries == nil {
			pskState.tries = map[int64]int{}
		}
		pskState.tries[host.NodeID]++
		wait := 15 * time.Second
		for n := 1; n < pskState.tries[host.NodeID] && wait < 5*time.Minute; n++ {
			wait *= 2
		}
		if pskState.next == nil {
			pskState.next = map[int64]time.Time{}
		}
		pskState.next[host.NodeID] = time.Now().Add(wait)
		changed = true
	}
	if changed {
		pskState.current = summarizePSK(pskState.current.ID, pskState.current.Sequence, pskState.current.Hosts)
	}
}

func NoteApplied(nodeID int64, rotationID string) {
	if pskPool != nil {
		noteAppliedDB(nodeID, rotationID)
		return
	}
	pskState.Lock()
	defer pskState.Unlock()
	if rotationID == "" || pskState.current == nil || pskState.current.ID != rotationID {
		return
	}
	panelID, _ := panelHost()
	if nodeID == panelID {
		return
	}
	changed := false
	for i := range pskState.current.Hosts {
		host := &pskState.current.Hosts[i]
		if host.NodeID != nodeID || (host.Status != "pending" && host.Status != "failed") {
			continue
		}
		host.Status = "applied"
		host.Error = ""
		changed = true
	}
	if changed {
		pskState.current = summarizePSK(pskState.current.ID, pskState.current.Sequence, pskState.current.Hosts)
	}
}

func summarizePSK(id string, sequence int, hosts []PSKHost) *PSKProgress {
	progress := &PSKProgress{ID: id, Sequence: sequence, Hosts: hosts, Total: len(hosts)}
	for _, host := range hosts {
		switch host.Status {
		case "applied":
			progress.Applied++
		case "pending":
			progress.Pending++
		case "failed":
			progress.Failed++
		case "superseded":
			progress.Superseded++
		case "skipped":
			progress.Skipped++
		}
	}
	switch {
	case progress.Total > 0 && progress.Applied+progress.Skipped == progress.Total:
		progress.Status = "applied"
	case progress.Failed > 0 || progress.Superseded > 0:
		progress.Status = "partial"
	default:
		progress.Status = "pending"
	}
	return progress
}
