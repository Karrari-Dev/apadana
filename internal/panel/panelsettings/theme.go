package panelsettings

import (
	"encoding/json"
	"regexp"
	"strings"
)

type themeColors struct {
	TextPrimary    *string `json:"textPrimary"`
	TextMuted      *string `json:"textMuted"`
	Accent         *string `json:"accent"`
	AccentGradient *string `json:"accentGradient"`
}

type themePack struct {
	Kind      string      `json:"kind"`
	Version   int         `json:"version"`
	Glass     bool        `json:"glass"`
	Intensity int         `json:"glassIntensity"`
	Light     themeColors `json:"light"`
	Dark      themeColors `json:"dark"`
}

func (s *Store) Theme() map[string]any {
	return themeFromJSON(s.Read().ThemeJSON)
}

func ThemeDocument(raw string) map[string]any { return themeFromJSON(raw) }

func EncodeTheme(body []byte) (string, map[string]any, error) {
	pack, encoded, err := decodeTheme(body)
	if err != nil {
		return "", nil, err
	}
	return encoded, themeJSON(pack), nil
}

func subscriptionTheme(v Values) map[string]any {
	if v.SubInherit {
		return themeFromJSON(v.ThemeJSON)
	}
	return themeFromJSON(v.SubThemeJSON)
}

func themeFromJSON(raw string) map[string]any {
	pack := defaultThemePack()
	if raw != "" && json.Unmarshal([]byte(raw), &pack) != nil {
		pack = defaultThemePack()
	}
	return themeJSON(pack)
}

func (s *Store) SetTheme(raw []byte) (map[string]any, error) {
	pack, encoded, err := decodeTheme(raw)
	if err != nil {
		return nil, err
	}
	if _, err = s.update(func(v *Values) { v.ThemeJSON = encoded }); err != nil {
		return nil, err
	}
	return themeJSON(pack), nil
}

func (s *Store) SetSubTheme(raw []byte) (map[string]any, error) {
	_, encoded, err := decodeTheme(raw)
	if err != nil {
		return nil, err
	}
	if _, err = s.update(func(v *Values) { v.SubThemeJSON = encoded }); err != nil {
		return nil, err
	}
	return s.Appearance(), nil
}

func (s *Store) ResetSubTheme() (map[string]any, error) {
	if _, err := s.update(func(v *Values) { v.SubThemeJSON = "" }); err != nil {
		return nil, err
	}
	return s.Appearance(), nil
}

func decodeTheme(raw []byte) (themePack, string, error) {
	var body struct {
		Kind      string       `json:"kind"`
		Version   float64      `json:"version"`
		Glass     *bool        `json:"glass"`
		Intensity *float64     `json:"glassIntensity"`
		Light     *themeColors `json:"light"`
		Dark      *themeColors `json:"dark"`
	}
	if json.Unmarshal(raw, &body) != nil || body.Kind != "apadana-theme" || body.Version != 1 {
		return themePack{}, "", detail(ErrInvalid, "invalid panel theme")
	}
	pack := defaultThemePack()
	if body.Glass != nil {
		pack.Glass = *body.Glass
	}
	if body.Intensity != nil {
		if *body.Intensity < 0 || *body.Intensity > 100 || *body.Intensity != float64(int(*body.Intensity)) {
			return themePack{}, "", detail(ErrInvalid, "invalid panel theme")
		}
		pack.Intensity = int(*body.Intensity)
	}
	var err error
	if body.Light != nil {
		if pack.Light, err = cleanColors(*body.Light); err != nil {
			return themePack{}, "", err
		}
	}
	if body.Dark != nil {
		if pack.Dark, err = cleanColors(*body.Dark); err != nil {
			return themePack{}, "", err
		}
	}
	encoded, err := json.Marshal(pack)
	if err != nil || len(encoded) > 4000 {
		return themePack{}, "", detail(ErrInvalid, "invalid panel theme")
	}
	return pack, string(encoded), nil
}

func (s *Store) ResetTheme() (map[string]any, error) {
	if _, err := s.update(func(v *Values) { v.ThemeJSON = "" }); err != nil {
		return nil, err
	}
	return themeJSON(defaultThemePack()), nil
}

func defaultThemePack() themePack {
	return themePack{Kind: "apadana-theme", Version: 1, Glass: true, Intensity: 100}
}

func themeJSON(pack themePack) map[string]any {
	return map[string]any{
		"kind": pack.Kind, "version": pack.Version, "glass": pack.Glass, "glassIntensity": pack.Intensity,
		"light": colorJSON(pack.Light), "dark": colorJSON(pack.Dark),
	}
}

func colorJSON(colors themeColors) map[string]any {
	return map[string]any{
		"textPrimary": colorValue(colors.TextPrimary), "textMuted": colorValue(colors.TextMuted),
		"accent": colorValue(colors.Accent), "accentGradient": colorValue(colors.AccentGradient),
	}
}

func colorValue(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

var themeHex = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func cleanColors(colors themeColors) (themeColors, error) {
	var err error
	if colors.TextPrimary, err = cleanHex(colors.TextPrimary); err != nil {
		return themeColors{}, err
	}
	if colors.TextMuted, err = cleanHex(colors.TextMuted); err != nil {
		return themeColors{}, err
	}
	if colors.Accent, err = cleanHex(colors.Accent); err != nil {
		return themeColors{}, err
	}
	if colors.AccentGradient, err = cleanHex(colors.AccentGradient); err != nil {
		return themeColors{}, err
	}
	return colors, nil
}

func cleanHex(value *string) (*string, error) {
	if value == nil {
		return nil, nil
	}
	text := strings.TrimSpace(*value)
	if text == "" {
		return nil, nil
	}
	if !themeHex.MatchString(text) {
		return nil, detail(ErrInvalid, "colour must be #RRGGBB")
	}
	text = strings.ToLower(text)
	return &text, nil
}
