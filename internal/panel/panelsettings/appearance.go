package panelsettings

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

type appSet struct {
	IOS     string          `json:"ios"`
	Android string          `json:"android"`
	Windows string          `json:"windows"`
	MacOS   string          `json:"macos"`
	Linux   string          `json:"linux"`
	Hidden  map[string]bool `json:"hidden,omitempty"`
}

type appFile struct {
	OpenVPN    appSet `json:"openvpn"`
	WireGuard  appSet `json:"wireguard"`
	AnyConnect appSet `json:"anyconnect"`
	L2TP       appSet `json:"l2tp"`
}

func (s *Store) Appearance() map[string]any {
	v := s.Read()
	apps := decodeApps(v.AppsJSON)
	return map[string]any{
		"inherit": v.SubInherit,
		"theme":   subscriptionTheme(v),
		"brand": map[string]any{
			"name": v.BrandName, "welcome_text": v.BrandWelcome, "support_contact": v.BrandSupport,
			"channel_url": v.BrandChannel, "has_logo": len(v.Logo) > 0, "logo_rev": v.LogoRev,
		},
		"apps": apps,
	}
}

func (s *Store) SetInherit(inherit bool) map[string]any {
	_, _ = s.update(func(v *Values) { v.SubInherit = inherit })
	return s.Appearance()
}

func (s *Store) SetBrand(name, welcome, support, channel string) (map[string]any, error) {
	name, err := plainText(name, 64, false)
	if err != nil {
		return nil, err
	}
	welcome, err = plainText(welcome, 280, true)
	if err != nil {
		return nil, err
	}
	support, err = supportContact(support)
	if err != nil {
		return nil, err
	}
	channel, err = channelURL(channel)
	if err != nil {
		return nil, err
	}
	if _, err = s.update(func(v *Values) {
		v.BrandName, v.BrandWelcome, v.BrandSupport, v.BrandChannel = name, welcome, support, channel
	}); err != nil {
		return nil, err
	}
	return s.Appearance(), nil
}

func (s *Store) SetApps(raw []byte) (map[string]any, error) {
	var body struct {
		OpenVPN    appSet `json:"openvpn"`
		WireGuard  appSet `json:"wireguard"`
		AnyConnect appSet `json:"anyconnect"`
		L2TP       appSet `json:"l2tp"`
	}
	if json.Unmarshal(raw, &body) != nil {
		return nil, ErrInvalid
	}
	sets := []*appSet{&body.OpenVPN, &body.WireGuard, &body.AnyConnect, &body.L2TP}
	for _, item := range sets {
		for platform, hidden := range item.Hidden {
			switch platform {
			case "ios", "android", "windows", "macos", "linux":
				if !hidden {
					delete(item.Hidden, platform)
				}
			default:
				return nil, ErrInvalid
			}
		}
		var err error
		if item.IOS, err = httpsURL(item.IOS); err != nil {
			return nil, err
		}
		if item.Android, err = httpsURL(item.Android); err != nil {
			return nil, err
		}
		if item.Windows, err = httpsURL(item.Windows); err != nil {
			return nil, err
		}
		if item.MacOS, err = httpsURL(item.MacOS); err != nil {
			return nil, err
		}
		if item.Linux, err = httpsURL(item.Linux); err != nil {
			return nil, err
		}
	}
	encoded, err := json.Marshal(appFile{body.OpenVPN, body.WireGuard, body.AnyConnect, body.L2TP})
	if err != nil || len(encoded) > 8000 {
		return nil, ErrInvalid
	}
	if _, err = s.update(func(v *Values) { v.AppsJSON = string(encoded) }); err != nil {
		return nil, err
	}
	return s.Appearance(), nil
}

func (s *Store) SetLogo(body []byte) (map[string]any, error) {
	if len(body) < 8 || len(body) > 512*1024 || !imageBytes(body) {
		return nil, ErrInvalid
	}
	sum := sha256.Sum256(body)
	rev := hex.EncodeToString(sum[:8])
	kept := append([]byte(nil), body...)
	if _, err := s.update(func(v *Values) {
		v.Logo = kept
		v.LogoRev = rev
	}); err != nil {
		return nil, err
	}
	return s.Appearance(), nil
}

func (s *Store) ClearLogo() map[string]any {
	_, _ = s.update(func(v *Values) {
		v.Logo = nil
		v.LogoRev = ""
	})
	return s.Appearance()
}

func (s *Store) LogoBytes() ([]byte, string, bool) {
	v := s.Read()
	if len(v.Logo) == 0 {
		return nil, "", false
	}
	return append([]byte(nil), v.Logo...), v.LogoRev, true
}

func decodeApps(raw string) map[string]any {
	var file appFile
	_ = json.Unmarshal([]byte(raw), &file)
	one := func(item appSet) map[string]any {
		row := map[string]any{"ios": item.IOS, "android": item.Android, "windows": item.Windows, "macos": item.MacOS, "linux": item.Linux}
		if len(item.Hidden) != 0 {
			row["hidden"] = item.Hidden
		}
		return row
	}
	return map[string]any{
		"openvpn": one(file.OpenVPN), "wireguard": one(file.WireGuard),
		"anyconnect": one(file.AnyConnect), "l2tp": one(file.L2TP),
	}
}

func plainText(value string, max int, newline bool) (string, error) {
	value = strings.TrimSpace(value)
	if newline {
		value = strings.ReplaceAll(strings.ReplaceAll(value, "\r\n", "\n"), "\r", "\n")
	}
	if utf8.RuneCountInString(value) > max || strings.ContainsAny(value, "<>&") {
		return "", ErrInvalid
	}
	for _, ch := range value {
		if newline && ch == '\n' {
			continue
		}
		if ch < 32 || ch == 127 || ch == '\u2028' || ch == '\u2029' {
			return "", ErrInvalid
		}
	}
	if !newline && strings.ContainsAny(value, "\r\n") {
		return "", ErrInvalid
	}
	return value, nil
}

var tgUser = regexp.MustCompile(`^@[A-Za-z][A-Za-z0-9_]{4,31}$`)
var tgBare = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{4,31}$`)
var tmePath = regexp.MustCompile(`^https://t\.me/[A-Za-z0-9_+=/.-]{3,128}(?:\?[A-Za-z0-9_=&%.-]{0,128})?$`)

func supportContact(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if strings.HasPrefix(strings.ToLower(value), "javascript:") || strings.HasPrefix(strings.ToLower(value), "data:") {
		return "", ErrInvalid
	}
	if tgBare.MatchString(value) {
		value = "@" + value
	} else {
		value = telegramURL(value)
	}
	if tgUser.MatchString(value) || tmePath.MatchString(value) {
		return value, nil
	}
	return "", ErrInvalid
}

func channelURL(value string) (string, error) {
	value = telegramURL(strings.TrimSpace(value))
	if value == "" {
		return "", nil
	}
	if strings.HasPrefix(strings.ToLower(value), "javascript:") || strings.HasPrefix(strings.ToLower(value), "data:") || !tmePath.MatchString(value) {
		return "", ErrInvalid
	}
	return value, nil
}

func telegramURL(value string) string {
	lower := strings.ToLower(value)
	for _, prefix := range []string{"https://www.telegram.me/", "http://www.telegram.me/", "https://telegram.me/", "http://telegram.me/", "telegram.me/", "https://www.t.me/", "http://www.t.me/", "https://t.me/", "http://t.me/", "t.me/"} {
		if strings.HasPrefix(lower, prefix) {
			return "https://t.me/" + value[len(prefix):]
		}
	}
	return value
}

func httpsURL(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if len(value) > 512 || strings.ContainsAny(value, " \t\r\n<>\"'\\") {
		return "", ErrInvalid
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return "", ErrInvalid
	}
	return value, nil
}

func imageBytes(body []byte) bool {
	if len(body) >= 8 && body[0] == 0x89 && body[1] == 'P' && body[2] == 'N' && body[3] == 'G' {
		return true
	}
	return len(body) >= 3 && body[0] == 0xff && body[1] == 0xd8 && body[2] == 0xff
}
