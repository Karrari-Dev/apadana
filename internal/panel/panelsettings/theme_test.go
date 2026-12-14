package panelsettings

import "testing"

func TestThemeStoresColoursAndResetClearsThem(t *testing.T) {
	store := NewMemory(8443)
	saved, err := store.SetTheme([]byte(`{"kind":"apadana-theme","version":1,"light":{"accent":"#2E6FF2"},"dark":{"textPrimary":"#FFFFFF"}}`))
	if err != nil {
		t.Fatal(err)
	}
	light := saved["light"].(map[string]any)
	dark := saved["dark"].(map[string]any)
	if light["accent"] != "#2e6ff2" || dark["textPrimary"] != "#ffffff" {
		t.Fatal("stored")
	}
	if again := store.Theme(); again["light"].(map[string]any)["accent"] == nil {
		t.Fatal("read")
	}
	if _, err = store.SetTheme([]byte(`{"kind":"apadana-theme","version":1,"light":{"accent":"red"}}`)); err == nil {
		t.Fatal("bad colour")
	}
	if _, err = store.SetTheme([]byte(`{"kind":"other","version":1}`)); err == nil {
		t.Fatal("bad kind")
	}
	reset, err := store.ResetTheme()
	if err != nil || reset["light"].(map[string]any)["accent"] != nil || store.Read().ThemeJSON != "" {
		t.Fatal("reset")
	}
}

func TestSubscriptionThemeFollowsInherit(t *testing.T) {
	store := NewMemory(8443)
	if _, err := store.SetTheme([]byte(`{"kind":"apadana-theme","version":1,"light":{"accent":"#112233"}}`)); err != nil {
		t.Fatal(err)
	}
	store.SetInherit(false)
	sub, err := store.SetSubTheme([]byte(`{"kind":"apadana-theme","version":1,"dark":{"accent":"#445566"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if sub["inherit"] != false || sub["theme"].(map[string]any)["dark"].(map[string]any)["accent"] != "#445566" {
		t.Fatal("subscription theme")
	}
	if sub["theme"].(map[string]any)["light"].(map[string]any)["accent"] != nil {
		t.Fatal("subscription theme copied the panel")
	}
	inherited := store.SetInherit(true)
	if inherited["theme"].(map[string]any)["light"].(map[string]any)["accent"] != "#112233" {
		t.Fatal("inherited theme")
	}
	cleared, err := store.ResetSubTheme()
	if err != nil || store.Read().SubThemeJSON != "" || cleared["theme"].(map[string]any)["light"].(map[string]any)["accent"] != "#112233" {
		t.Fatal("subscription reset")
	}
}
