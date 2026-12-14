package wgpolicykernel

import (
	"context"
	"encoding/json"
	"testing"

	"apadana.local/apadana/internal/platform/wgnative"
)

func TestKernelTCActualIngressReadback(t *testing.T) {
	for _, name := range []string{"captured-pair", "direct-detail", "jammy-skip-hw", "skip-hw-false", "skip-hw-null", "empty", "null", "header-only", "header-mismatch", "header-extra", "duplicate-detail", "nonzero-chain", "wrong-protocol", "string-pref", "obsolete-action", "mirror", "foreign-device", "nonstolen", "zero-index", "shared-bind", "extra-action-field", "extra-options-field", "missing-handle"} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := kernelTarget(t)
			items, err := tcList([]byte(capturedTC61Ingress))
			if err != nil || len(items) != 2 {
				t.Fatal("actual ingress fixture")
			}
			options := obj(items[1], "options")
			action := options["actions"].([]any)[0].(map[string]any)
			switch name {
			case "direct-detail":
				items = items[1:]
			case "jammy-skip-hw":
				options["skip_hw"] = true
			case "skip-hw-false":
				options["skip_hw"] = false
			case "skip-hw-null":
				options["skip_hw"] = nil
			case "empty":
				items = []map[string]any{}
			case "null":
				items = nil
			case "header-only":
				items = items[:1]
			case "header-mismatch":
				items[0]["pref"] = json.Number("2")
			case "header-extra":
				items[0]["extra"] = true
			case "duplicate-detail":
				items = append(items, items[1])
			case "nonzero-chain":
				items[0]["chain"], items[1]["chain"] = json.Number("1"), json.Number("1")
			case "wrong-protocol":
				items[0]["protocol"], items[1]["protocol"] = "ip", "ip"
			case "string-pref":
				items[0]["pref"], items[1]["pref"] = "1", "1"
			case "obsolete-action":
				delete(action, "mirred_action")
				action["eaction"] = "redirect"
			case "mirror":
				action["mirred_action"] = "mirror"
			case "foreign-device":
				action["to_dev"] = "foreign0"
			case "nonstolen":
				obj(action, "control_action")["type"] = "pipe"
			case "zero-index":
				action["index"] = json.Number("0")
			case "shared-bind":
				action["bind"] = json.Number("2")
			case "extra-action-field":
				action["extra"] = true
			case "extra-options-field":
				options["extra"] = true
			case "missing-handle":
				delete(options, "handle")
			}
			raw, _ := json.Marshal(items)
			d := &Driver{cfg: cfg, names: derive(cfg), identity: func(context.Context) error { return nil }}
			d.run = func(_ context.Context, r execRequest, guard wgnative.MutationGuard) ([]byte, error) {
				if r.tool != "tc" || r.mutation || guard != nil || len(r.args) != 7 || r.args[6] != "ffff:" {
					t.Fatal("unexpected ingress read")
				}
				return raw, nil
			}
			present, err := d.ingressRead(context.Background())
			if name == "captured-pair" || name == "direct-detail" || name == "jammy-skip-hw" {
				if err != nil || !present {
					t.Fatal("actual pinned ingress rejected", err)
				}
			} else if name == "empty" {
				if err != nil || present {
					t.Fatal("empty ingress inventory misread")
				}
			} else if err == nil || present {
				t.Fatal("foreign or malformed ingress accepted")
			}
		})
	}
}

func TestKernelTCActualEmptyOwnedGraph(t *testing.T) {
	for _, up := range []bool{false, true} {
		name := "wireguard"
		if up {
			name = "ifb"
		}
		t.Run(name, func(t *testing.T) {
			cfg, _ := kernelTarget(t)
			d := &Driver{cfg: cfg, names: derive(cfg), targets: map[uint16]persistedTarget{}, identity: func(context.Context) error { return nil }}
			d.run = func(_ context.Context, r execRequest, _ wgnative.MutationGuard) ([]byte, error) {
				switch r.args[1] {
				case "qdisc":
					if up {
						return []byte(capturedTC61IFBQdisc), nil
					}
					return []byte(capturedTC61WGQdisc), nil
				case "class":
					return nil, nil
				case "filter":
					return []byte("[]"), nil
				}
				return nil, ErrNative
			}
			graph, err := d.tcRead(context.Background(), cfg.Native.Name)
			if err != nil || d.verifyTC(graph, up, true) != nil {
				t.Fatal("actual empty HTB/ingress graph rejected", err)
			}
		})
	}
}

func TestKernelTCPinnedFlowerEnvelope(t *testing.T) {
	for _, name := range []string{"pair", "direct", "missing-detail", "duplicate", "header-extra", "nonzero-chain", "wrong-protocol", "string-pref", "wrong-handle", "unknown-option", "wrong-class", "wrong-direction", "offload"} {
		t.Run(name, func(t *testing.T) {
			cfg, target := kernelTarget(t)
			d := &Driver{cfg: cfg}
			graph := tcFixture(d, target, false)
			detail := graph.filters[0]
			header := map[string]any{"protocol": "ip", "pref": json.Number("2"), "kind": "flower", "chain": json.Number("0")}
			items := []map[string]any{header, detail}
			switch name {
			case "direct":
				items = items[1:]
			case "missing-detail":
				items = items[:1]
			case "duplicate":
				items = append(items, detail)
			case "header-extra":
				header["extra"] = true
			case "nonzero-chain":
				header["chain"], detail["chain"] = json.Number("1"), json.Number("1")
			case "wrong-protocol":
				header["protocol"], detail["protocol"] = "ipv6", "ipv6"
			case "string-pref":
				header["pref"], detail["pref"] = "2", "2"
			case "wrong-handle":
				obj(detail, "options")["handle"] = json.Number("3")
			case "unknown-option":
				obj(detail, "options")["actions"] = []any{map[string]any{"drop": nil}}
			case "wrong-class":
				obj(detail, "options")["classid"] = "1:3"
			case "wrong-direction":
				obj(detail, "options")["keys"] = map[string]any{"eth_type": "ipv4", "src_ip": target.AddressIPv4.Addr().String()}
			case "offload":
				obj(detail, "options")["skip_hw"] = false
			}
			records, err := tcFilterRecords(items, "flower", "ip")
			valid := err == nil && len(records) == 1 && filterMatches(records[0], target, 2, false)
			if (name == "pair" || name == "direct") != valid {
				t.Fatal("typed flower envelope validation mismatch", err)
			}
		})
	}
}
