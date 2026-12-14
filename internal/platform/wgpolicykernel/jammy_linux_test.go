//go:build linux

package wgpolicykernel

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"

	"apadana.local/apadana/internal/platform/wgnative"
)

func TestJammyActualHTBAndTCProfile(t *testing.T) {
	raw, err := os.ReadFile("testdata/jammy-tools.txt")
	if err != nil {
		t.Fatal("actual Jammy fixture")
	}
	lines := strings.Split(string(raw), "\n")
	payload, err := hex.DecodeString(strings.TrimSpace(strings.TrimPrefix(lines[3], "TCLASS ")))
	if err != nil || len(payload) != 236 {
		t.Fatal("actual HTB netlink message")
	}
	row, _, err := decodeHTBClass(payload[16:], 2)
	target := actualUbuntuHTBTarget(t)
	if err != nil || !classMatches(row, target, 1) {
		t.Fatal("actual Jammy exact legacy encoder rejected", err)
	}
	qdisc, err := tcList([]byte(lines[0]))
	if err != nil || !queueMatches(qdisc[1], 1) {
		t.Fatal("actual Jammy CoDel queue rejected")
	}
	flower, err := tcList([]byte(lines[1]))
	if err == nil {
		flower, err = tcFilterRecords(flower, "flower", "ip")
	}
	target.AddressIPv4 = netip.MustParsePrefix("10.47.0.2/32")
	if err != nil || len(flower) != 1 || !filterMatches(flower[0], target, 1, false) {
		t.Fatal("actual Jammy flower rejected")
	}
}

func TestHTBEncoderPairsNeverMixOrTolerateDrift(t *testing.T) {

	for _, pair := range []struct {
		buffer, cbuffer uint32
		valid           bool
	}{{156226, 156129, true}, {156218, 156125, true}, {156226, 156125, false}, {156218, 156129, false}, {156225, 156129, false}, {156227, 156129, false}} {
		p := tcHTBParameters{rate: 160125, ceil: 160125, buffer: pair.buffer, cbuffer: pair.cbuffer, quantum: 1514, linklayer: 1, ceilLinklayer: 1}
		if p.matches(1281) != pair.valid {
			t.Fatal("mixed/rounded HTB encoder pair accepted")
		}
		p.rate++
		if p.matches(1281) {
			t.Fatal("inexact byte rate accepted")
		}
	}
}

func TestJammyNFTMissingJSONCommentRequiresBoundNativeOwner(t *testing.T) {
	raw, err := os.ReadFile("testdata/jammy-closed.json")
	if err != nil {
		t.Fatal("actual nft1.0.2 closed fixture")
	}
	for _, mode := range []string{"owned", "missing-proof", "foreign-owner", "native-failure", "present-wrong-comment", "changed-rule", "changed-handle"} {
		t.Run(mode, func(t *testing.T) {
			cfg, _ := kernelTarget(t)
			d := &Driver{cfg: cfg, names: derive(cfg), marker: marker{Owner: "88888888-8888-4888-8888-888888888888"}, identity: func(context.Context) error { return nil }}
			observation := bytes.Clone(raw)
			switch mode {
			case "present-wrong-comment":
				observation = bytes.Replace(observation, []byte(`"handle": 2}`), []byte(`"handle": 2,"comment":"foreign"}`), 1)
			case "changed-rule":
				observation = bytes.Replace(observation, []byte(`"drop": null`), []byte(`"accept": null`), 1)
			case "changed-handle":
				observation = bytes.Replace(observation, []byte(`"handle": 2}`), []byte(`"handle": 3}`), 1)
			}
			d.run = func(context.Context, execRequest, wgnative.MutationGuard) ([]byte, error) { return observation, nil }
			if mode != "missing-proof" {
				d.tableComment = func(_ context.Context, family, name string, handle uint64) (string, error) {
					if mode == "present-wrong-comment" {
						t.Fatal("present wrong JSON comment gained native fallback")
					}
					if family != "inet" || name != d.names.Table || handle != 2 || mode == "native-failure" {
						return "", errors.New("synthetic native proof rejected")
					}
					if mode == "foreign-owner" {
						return "foreign", nil
					}
					return "apadana:" + d.marker.Owner, nil
				}
			}
			_, err := d.nftRead(context.Background())
			if (mode == "owned") != (err == nil) {
				t.Fatal("missing JSON ownership gained unproved or weakened rule fallback", err)
			}
		})
	}
}

func TestJammyNFTActualTimeoutSecondsRetainWatchdogBounds(t *testing.T) {
	raw, err := os.ReadFile("testdata/jammy-finite.json")
	if err != nil {
		t.Fatal("actual nft1.0.2 timed fixture")
	}
	cfg, _ := kernelTarget(t)
	cfg.Pool, cfg.ServerAddress = netip.MustParsePrefix("10.47.0.0/24"), netip.MustParseAddr("10.47.0.1")
	d := &Driver{cfg: cfg, names: derive(cfg), marker: marker{Owner: "88888888-8888-4888-8888-888888888888"}}
	owner := "apadana:" + d.marker.Owner
	if _, err := d.parseNFTComment(raw, owner, 2); err == nil {
		t.Fatal("actual diagnostic20s watchdog exceeded production5s maximum")
	}

	var doc map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&doc) != nil {
		t.Fatal("decode actual timed fixture")
	}
	for _, entry := range doc["nftables"].([]any) {
		set, ok := entry.(map[string]any)["set"].(map[string]any)
		if ok && set["name"] == "watchdog" {
			elem := set["elem"].([]any)[0].(map[string]any)["elem"].(map[string]any)
			elem["timeout"], elem["expires"] = json.Number("3"), json.Number("2")
		}
	}
	derived, _ := json.Marshal(doc)
	state, err := d.parseNFTComment(derived, owner, 2)
	if err != nil || state.watch["apdt0"] != 2 || state.admitted[netip.MustParseAddr("10.47.0.2")] != 29 {
		t.Fatal("nft1.0.2 time unit or strict watchdog bounds changed", err)
	}
}
