package wgpolicykernel

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestKernelNFTActualPinnedAnonymousInterfaceSet(t *testing.T) {
	for _, name := range []string{"captured-order", "other-member-order", "duplicate-member", "missing-member", "foreign-member", "extra-member", "changed-op", "changed-left", "changed-jump", "reordered-expressions", "extra-expression", "extra-match-field", "changed-comment", "changed-chain", "extra-set-field"} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := kernelTarget(t)
			d := &Driver{cfg: cfg, names: derive(cfg), marker: marker{Owner: "88888888-8888-4888-8888-888888888888"}}
			var doc map[string]any
			decoder := json.NewDecoder(bytes.NewBufferString(capturedNFT109Closed))
			decoder.UseNumber()
			if decoder.Decode(&doc) != nil {
				t.Fatal("invalid captured public fixture")
			}
			var first map[string]any
			for _, entry := range doc["nftables"].([]any) {
				rule, ok := entry.(map[string]any)["rule"].(map[string]any)
				if !ok {
					continue
				}
				if rule["comment"] == d.marker.Owner+"/r6" {
					first = rule
				}
				if name == "other-member-order" {
					expr := rule["expr"].([]any)
					match, ok := expr[0].(map[string]any)["match"].(map[string]any)
					if !ok {
						continue
					}
					set, ok := match["right"].(map[string]any)
					if ok {
						members := set["set"].([]any)
						members[0], members[1] = members[1], members[0]
					}
				}
			}
			if first == nil {
				t.Fatal("captured fixed dispatcher missing")
			}
			expr := first["expr"].([]any)
			match := expr[0].(map[string]any)["match"].(map[string]any)
			set := match["right"].(map[string]any)
			members := set["set"].([]any)
			if name == "captured-order" && (members[0] != cfg.Native.Name || members[1] != d.names.IFB) {
				t.Fatal("actual pinned member order was not retained")
			}
			switch name {
			case "duplicate-member":
				members[1] = members[0]
			case "missing-member":
				set["set"] = members[:1]
			case "foreign-member":
				members[1] = "foreign0"
			case "extra-member":
				set["set"] = append(members, "foreign0")
			case "changed-op":
				match["op"] = "!="
			case "changed-left":
				match["left"] = meta("oifname")
			case "changed-jump":
				expr[1] = map[string]any{"jump": map[string]any{"target": "to_wg"}}
			case "reordered-expressions":
				expr[0], expr[1] = expr[1], expr[0]
			case "extra-expression":
				first["expr"] = append(expr, map[string]any{"accept": nil})
			case "extra-match-field":
				match["extra"] = true
			case "changed-comment":
				first["comment"] = d.marker.Owner + "/unexpected"
			case "changed-chain":
				first["chain"] = "output"
			case "extra-set-field":
				set["extra"] = true
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal("encode public fixture")
			}
			state, err := d.parseNFT(raw)
			if name == "captured-order" || name == "other-member-order" {
				if err != nil || !state.exists || len(state.watch) != 0 || len(state.admitted) != 0 {
					t.Fatal("exact owned closed profile rejected", err)
				}
			} else if err == nil {
				t.Fatal("modified dispatcher graph accepted")
			}
		})
	}
}
