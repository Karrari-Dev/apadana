package clientprofile

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"apadana.local/apadana/internal/domain/command"
)

const (
	OpenVPNExtension   = ".ovpn"
	WireGuardExtension = ".conf"
	L2TPExtension      = ".l2tp.txt"
	MaxTemplateLength  = 64
	wireGuardMaxBase   = 28
	storageLimit       = 80
)

var ErrInvalidTemplate = errors.New("invalid config name template")

func Name(username, extension string) string {
	if !command.ValidLoginName(username) {
		return ""
	}
	return username + extension
}

func StorageName(username, extension string) string {
	name := Name(username, extension)
	if len(name) > storageLimit {
		return "profile" + extension
	}
	return name
}

func ValidStorageName(username, extension, filename string) bool {
	name := Name(username, extension)
	return name != "" && (filename == name || filename == StorageName(username, extension))
}

func ValidateTemplate(template string) error {
	trimmed := strings.TrimSpace(template)
	if utf8.RuneCountInString(trimmed) > MaxTemplateLength {
		return ErrInvalidTemplate
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return ErrInvalidTemplate
		}
	}
	return nil
}

func RenderOpenVPN(template, username, nodeName string) string {
	trimmed := strings.TrimSpace(template)
	if trimmed == "" {
		base := sanitizeOpenVPN(username)
		if base == "" {
			base = "apadana"
		}
		return base + OpenVPNExtension
	}
	expanded := expandPlaceholders(trimmed, username, nodeName)
	expanded = stripSuffixFold(expanded, OpenVPNExtension)
	base := sanitizeOpenVPN(expanded)
	if base == "" {
		base = sanitizeOpenVPN(username)
	}
	if base == "" {
		base = "apadana"
	}
	return base + OpenVPNExtension
}


func AppendOpenVPNTransport(filename, transport string) string {
	transport = strings.ToLower(strings.TrimSpace(transport))
	if transport != "udp" && transport != "tcp" {
		return filename
	}
	base := stripSuffixFold(filename, OpenVPNExtension)
	if base == "" {
		base = "apadana"
	}
	return base + "-" + transport + OpenVPNExtension
}

func RenderWireGuard(template, username, nodeName string, index, total int) string {
	trimmed := strings.TrimSpace(template)
	if trimmed == "" {
		base := username
		if base == "" {
			base = "apadana"
		}
		if total <= 1 || index <= 1 {
			return base + WireGuardExtension
		}
		return base + "-" + strconv.Itoa(index) + WireGuardExtension
	}
	expanded := expandPlaceholders(trimmed, username, nodeName)
	expanded = stripSuffixFold(expanded, WireGuardExtension)
	base := sanitizeWireGuard(expanded)
	if base == "" {
		base = sanitizeWireGuard(username)
	}
	if base == "" {
		base = "apadana"
	}
	if len(base) > wireGuardMaxBase {
		base = strings.TrimRight(base[:wireGuardMaxBase], "-_")
		if base == "" {
			base = "apadana"
		}
	}
	if total > 1 && index >= 1 {
		return base + "-" + strconv.Itoa(index) + WireGuardExtension
	}
	return base + WireGuardExtension
}

func expandPlaceholders(template, username, nodeName string) string {
	var b strings.Builder
	b.Grow(len(template) + len(username) + len(nodeName))
	for i := 0; i < len(template); {
		rest := template[i:]
		if len(rest) >= 10 && strings.EqualFold(rest[:10], "{username}") {
			b.WriteString(strings.TrimSpace(username))
			i += 10
			continue
		}
		if len(rest) >= 6 && strings.EqualFold(rest[:6], "{node}") {
			b.WriteString(strings.TrimSpace(nodeName))
			i += 6
			continue
		}
		b.WriteByte(template[i])
		i++
	}
	return b.String()
}

func stripSuffixFold(value, ext string) string {
	out := strings.TrimSpace(value)
	for len(out) >= len(ext) && strings.EqualFold(out[len(out)-len(ext):], ext) {
		out = strings.TrimSpace(out[:len(out)-len(ext)])
	}
	return out
}

func sanitizeOpenVPN(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	prevDash := false
	prevSpace := false
	for _, r := range value {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`/\:*?"<>|`, r) {
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
				prevSpace = false
			}
			continue
		}
		if r == '-' {
			if prevDash {
				continue
			}
			b.WriteByte('-')
			prevDash = true
			prevSpace = false
			continue
		}
		if r == ' ' || r == '\t' {
			if prevSpace || prevDash {
				continue
			}
			b.WriteByte(' ')
			prevSpace = true
			prevDash = false
			continue
		}
		b.WriteRune(r)
		prevDash = false
		prevSpace = false
	}
	cleaned := strings.Trim(b.String(), " .-")
	cleaned = collapseOpenVPNSeps(cleaned)
	if utf8.RuneCountInString(cleaned) > MaxTemplateLength {
		runes := []rune(cleaned)
		cleaned = strings.Trim(string(runes[:MaxTemplateLength]), " .-")
	}
	return cleaned
}

func collapseOpenVPNSeps(value string) string {
	for strings.Contains(value, "--") {
		value = strings.ReplaceAll(value, "--", "-")
	}
	for strings.Contains(value, " - ") {
		value = strings.ReplaceAll(value, " - ", "-")
	}
	return strings.Trim(value, " .-")
}

func sanitizeWireGuard(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	prevDash := false
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
			prevDash = false
			continue
		}
		if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-_")
}
