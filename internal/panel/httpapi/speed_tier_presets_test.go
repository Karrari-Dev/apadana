package httpapi

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTieredSpeedPatchParsing(t *testing.T) {
	p, err := wgHTTPParsePatch(t, `{"tiered_speed":{"enabled":true,"mode":"gb","window":"12h","tiers":[{"threshold":0.5,"speed_mbps":10},{"threshold":2,"speed_mbps":5}]}}`)
	if err != nil {
		t.Fatalf("tiered_speed-only patch failed: %v", err)
	}
	if p.TieredSpeed == nil || !p.TieredSpeed.Enabled || p.TieredSpeed.Mode != "gb" || p.TieredSpeed.Window != "12h" || len(p.TieredSpeed.Tiers) != 2 {
		t.Fatalf("unexpected tiered speed parse: %+v", p.TieredSpeed)
	}

	p2, err := wgHTTPParsePatch(t, `{"tiered_speed":null}`)
	if err != nil {
		t.Fatalf("tiered_speed null patch failed: %v", err)
	}
	if p2.TieredSpeed == nil || p2.TieredSpeed.Enabled {
		t.Fatalf("expected disabled tiered speed on null, got %+v", p2.TieredSpeed)
	}

	presetID := int64(42)
	p3, err := wgHTTPParsePatch(t, `{"speed_limit_kbps":15000,"tiered_speed":{"enabled":true,"preset_id":42,"mode":"gb","window":"24h","tiers":[]}}`)
	if err != nil {
		t.Fatalf("combined patch failed: %v", err)
	}
	if !p3.Policy.SpeedKbps.Present || p3.TieredSpeed == nil || p3.TieredSpeed.PresetID == nil || *p3.TieredSpeed.PresetID != presetID {
		t.Fatalf("unexpected combined patch: %+v", p3)
	}
}

func TestSubscriptionResponseExcludesTieredSpeed(t *testing.T) {
	portal := subscriptionPortalDTO{}
	raw, err := json.Marshal(portal)
	if err != nil {
		t.Fatalf("marshal subscriptionPortalDTO: %v", err)
	}
	if strings.Contains(string(raw), "tiered") || strings.Contains(string(raw), "preset") {
		t.Fatalf("subscriptionPortalDTO leaked tiered speed field: %s", string(raw))
	}
}
