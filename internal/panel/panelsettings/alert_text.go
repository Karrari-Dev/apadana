package panelsettings

import (
	"strings"
	"time"
	"unicode"
)

func FormatAlert(brand, timezone, severity, event, title, body string) string {
	label := strings.TrimSpace(brand)
	if label == "" {
		label = "Apadana"
	}
	tag := "🔵 INFO"
	switch severity {
	case "critical":
		tag = "🔴 CRITICAL"
	case "warning":
		tag = "⚠️ WARNING"
	case "resolved":
		tag = "✅ RESOLVED"
	}
	parts := []string{tag + " · " + label, strings.TrimSpace(title)}
	if line := clipAlert(body); line != "" {
		parts = append(parts, line)
	}
	parts = append(parts, "Time: "+AlertTime(timezone, time.Now()))
	if tags := strings.TrimSpace(hashtag(label) + " " + hashtag(severity) + " " + hashtag(event)); tags != "" {
		parts = append(parts, tags)
	}
	text := strings.Join(parts, "\n\n")
	if len(text) > 4000 {
		return text[:4000]
	}
	return text
}

func clipAlert(body string) string {
	var lines []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(line) > 300 {
			line = line[:300]
		}
		lines = append(lines, line)
		if len(lines) == 24 {
			break
		}
	}
	return strings.Join(lines, "\n")
}

func hashtag(value string) string {
	var b strings.Builder
	last := false
	for _, r := range strings.ToLower(strings.TrimSpace(value)) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			last = false
			continue
		}
		if !last && b.Len() > 0 {
			b.WriteByte('_')
			last = true
		}
	}
	cleaned := strings.Trim(b.String(), "_")
	if cleaned == "" {
		return ""
	}
	return "#" + cleaned
}

var tehran = time.FixedZone("Asia/Tehran", 3*3600+30*60)

func AlertTime(timezone string, at time.Time) string {
	if strings.EqualFold(strings.TrimSpace(timezone), "asia_tehran") {
		return at.In(tehran).Format("2006-01-02 15:04") + " Asia/Tehran"
	}
	return at.UTC().Format("2006-01-02 15:04") + " UTC"
}
