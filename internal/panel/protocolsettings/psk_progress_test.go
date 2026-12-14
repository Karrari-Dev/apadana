package protocolsettings

import (
	"sync"
	"testing"
	"time"
)

func TestPSKProgressRetriesOfflineNodes(t *testing.T) {
	UsePSKStore(nil)
	pskState.Lock()
	pskState.current = nil
	pskState.seq = 0
	pskState.next = nil
	pskState.tries = nil
	pskState.Unlock()
	PSKNodes = func() []PSKNode { return []PSKNode{{ID: 2, Name: "edge", Online: false}} }
	progress, err := BeginPSK()
	if err != nil || progress == nil || progress.Pending != 1 || progress.Applied != 1 || progress.Hosts[1].Status != "pending" {
		t.Fatal(progress)
	}
	pskState.Lock()
	pskState.next[2] = time.Now().Add(-time.Second)
	pskState.Unlock()
	AdvancePSK()
	again := CurrentPSK()
	if again == nil || again.Hosts[1].Error != "offline" || again.Status != "partial" || again.Failed != 1 {
		t.Fatal(again)
	}
	pskState.Lock()
	first := pskState.tries[2]
	wait := pskState.next[2]
	pskState.Unlock()
	if first != 1 || !wait.After(time.Now().Add(10*time.Second)) {
		t.Fatal(first, wait)
	}
	AdvancePSK()
	pskState.Lock()
	held := pskState.tries[2]
	pskState.Unlock()
	if held != 1 {
		t.Fatal(held)
	}
	pskState.Lock()
	pskState.next[2] = time.Now().Add(-time.Second)
	pskState.Unlock()
	AdvancePSK()
	pskState.Lock()
	second := pskState.tries[2]
	pskState.Unlock()
	if second != 2 {
		t.Fatal(second)
	}
	NoteApplied(2, "not-this")
	if CurrentPSK().Status != "partial" || CurrentPSK().Failed != 1 {
		t.Fatal("stale ack", CurrentPSK())
	}
	NoteApplied(2, progress.ID)
	done := CurrentPSK()
	if done == nil || done.Status != "applied" || done.Pending != 0 || done.Hosts[1].Status != "applied" {
		t.Fatal(done)
	}
}

func TestPSKPanelHostIsNotHardcoded(t *testing.T) {
	UsePSKStore(nil)
	prevNodes, prevPanel := PSKNodes, PSKPanel
	t.Cleanup(func() {
		PSKNodes, PSKPanel = prevNodes, prevPanel
		pskState.Lock()
		pskState.current = nil
		pskState.Unlock()
	})
	PSKPanel = func() (int64, string) { return 4, "Core" }
	PSKNodes = func() []PSKNode { return []PSKNode{{ID: 1, Name: "remote", Online: false}} }
	progress, err := BeginPSK()
	if err != nil || progress == nil || len(progress.Hosts) != 2 || progress.Hosts[0].NodeID != 4 || progress.Hosts[0].Name != "Core" || progress.Hosts[0].Status != "applied" {
		t.Fatal(progress)
	}
	if progress.Hosts[1].NodeID != 1 || progress.Hosts[1].Status != "pending" {
		t.Fatal(progress.Hosts)
	}
}

func TestBeginPSKErrorStaysWithTheCall(t *testing.T) {
	UsePSKStore(nil)
	prev := PSKNodes
	t.Cleanup(func() {
		PSKNodes = prev
		pskState.Lock()
		pskState.current = nil
		pskState.Unlock()
	})
	PSKNodes = func() []PSKNode { return []PSKNode{{ID: 2, Name: "edge", Online: true}} }
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			progress, err := BeginPSK()
			if err != nil || progress == nil {
				t.Errorf("begin %v %v", progress, err)
			}
		}()
	}
	wg.Wait()
	progress, err := BeginPSK()
	if err != nil || progress == nil {
		t.Fatal(err)
	}
	NoteAppliedDetail(2, progress.ID, "sync held accounts")
	done := CurrentPSK()
	if done == nil || done.Hosts[1].Status != "applied" || done.Hosts[1].Error != "sync held accounts" {
		t.Fatal(done)
	}
}
