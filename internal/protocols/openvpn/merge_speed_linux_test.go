//go:build linux

package openvpn

import (
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMergeSpeedsNeverUnshapesAnUnlistedSession(t *testing.T) {
	const alice, bob = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	body := "HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID,Data Channel Cipher\n" +
		"CLIENT_LIST," + alice + ",127.0.0.1:9,10.77.20.2,,1,1,2026-11-13 12:00:00,1,UNDEF,10,0,AES-256-GCM\n" +
		"CLIENT_LIST," + bob + ",127.0.0.1:10,10.77.20.3,,1,1,2026-11-13 12:00:00,1,UNDEF,11,0,AES-256-GCM\n"
	var mu sync.Mutex
	var calls []string
	oldTC, oldLink := tcCombined, linkCombined
	t.Cleanup(func() { tcCombined, linkCombined = oldTC, oldLink })
	tcCombined = func(args ...string) ([]byte, error) {
		mu.Lock()
		calls = append(calls, strings.Join(args, " "))
		mu.Unlock()
		return nil, nil
	}
	linkCombined = func(args ...string) ([]byte, error) { return []byte(strings.Join(args, " ")), nil }
	bobToken, ok := classToken("10.77.20.3")
	if !ok {
		t.Fatal("test address is outside the pool")
	}
	unshapedBob := func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, call := range calls {
			if strings.Contains(call, " del ") || strings.HasPrefix(call, "class del") || strings.HasPrefix(call, "filter del") {
				if strings.Contains(call, "1:"+bobToken+" ") || strings.HasSuffix(call, "1:"+bobToken) || strings.Contains(call, "pref "+strconv.FormatUint(hexToken(bobToken), 10)+" ") {
					return true
				}
			}
		}
		return false
	}
	rate := func(v int64) *int64 { return &v }
	r := &Running{device: "apovpn0"}
	pass := func(apply func([]SpeedLimit) error, limits []SpeedLimit) {
		r.statusAt, r.statusOf = time.Now(), body
		mu.Lock()
		calls = nil
		mu.Unlock()
		if err := apply(limits); err != nil {
			t.Fatal(err)
		}
		r.shapedMu.Lock()
		for address, have := range r.shaped {
			have.at = time.Now().Add(-time.Hour)
			r.shaped[address] = have
		}
		r.shapedMu.Unlock()
	}
	pass(r.ApplySpeeds, []SpeedLimit{{Name: alice, Kbps: rate(1000)}, {Name: bob, Kbps: rate(2000)}})
	pass(r.MergeSpeeds, []SpeedLimit{{Name: alice, Kbps: rate(500)}})
	if unshapedBob() {
		t.Fatal("a partial pass removed the shape of a user it did not list")
	}
	r.shapedMu.Lock()
	kept, known := r.shaped["10.77.20.3"], r.rates[bob]
	aliceNow := r.shaped["10.77.20.2"]
	r.shapedMu.Unlock()
	if kept.kbps != 2000 || known == nil || *known != 2000 || aliceNow.kbps != 500 {
		t.Fatalf("partial pass: bob=%+v rate=%v alice=%+v", kept, known, aliceNow)
	}
	pass(r.ApplySpeeds, []SpeedLimit{{Name: alice, Kbps: rate(500)}})
	if !unshapedBob() {
		t.Fatal("a full pass kept the shape of a user it no longer lists")
	}
}
