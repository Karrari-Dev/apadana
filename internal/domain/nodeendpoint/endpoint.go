package nodeendpoint

import (
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const Port = 8000
const RoutePrefix = "/api/v1/agent/"

var domain = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$`)

func Origin(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) > 1024 || strings.ContainsAny(raw, "?#\\") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	host := u.Hostname()
	if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
		if u.Scheme == "https" || ip.Zone() != "" {
			return ""
		}
	} else if len(host) > 253 || !domain.MatchString(host) {
		return ""
	}
	if p := u.Port(); p != "" {
		port, err := strconv.ParseUint(p, 10, 16)
		if err != nil || port == 0 {
			return ""
		}
	}
	return u.Scheme + "://" + net.JoinHostPort(host, strconv.Itoa(Port))
}
