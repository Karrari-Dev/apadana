package openvpn

import "strings"

const exitNotifyLine = "explicit-exit-notify 1"

func SetTransport(text, proto string) string {
	proto = strings.TrimSpace(proto)
	if proto == "" {
		proto = "udp"
	}
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines)+2)
	at := -1
	for _, line := range lines {
		if directive(line) == "proto" {
			if at >= 0 {
				continue
			}
			out = append(out, "proto "+proto)
			at = len(out) - 1
			continue
		}
		out = append(out, line)
	}
	if at < 0 {
		at = 0
		for i, line := range out {
			if directive(line) == "port" {
				at = i + 1
				break
			}
		}
		out = append(out[:at], append([]string{"proto " + proto}, out[at:]...)...)
	}
	if streamProto(proto) {
		return dropExitNotify(out)
	}
	for _, line := range out {
		if directive(line) == "explicit-exit-notify" {
			return strings.Join(out, "\n")
		}
	}
	out = append(out[:at+1], append([]string{exitNotifyLine}, out[at+1:]...)...)
	return strings.Join(out, "\n")
}

func FitExitNotify(text string) string {
	lines := strings.Split(text, "\n")
	for _, line := range lines {
		if directive(line) != "proto" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 1 && streamProto(fields[1]) {
			return dropExitNotify(lines)
		}
		return text
	}
	return text
}

func StreamTransport(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		if directive(line) == "proto" {
			fields := strings.Fields(line)
			return len(fields) > 1 && streamProto(fields[1])
		}
	}
	return false
}

func dropExitNotify(lines []string) string {
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if directive(line) == "explicit-exit-notify" {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func streamProto(proto string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(proto)), "tcp")
}

func directive(line string) string {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}
