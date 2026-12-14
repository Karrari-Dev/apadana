package sslhost

import (
	"errors"
	"net"
	"strconv"
	"strings"
)

const Root = "/var/lib/apadana/api/ssl"

var ErrRequest = errors.New("invalid certificate request")

type Request struct {
	Renew      bool
	Surface    string
	ResellerID int64
	Hostname   string
	Email      string
}

func Parse(line string) (Request, error) {
	fields := strings.Fields(line)
	var req Request
	if len(fields) == 5 && fields[0] == "renew" {
		req.Renew = true
		fields = fields[1:]
	}
	if len(fields) != 4 || (fields[0] != "panel" && fields[0] != "subscription") {
		return Request{}, ErrRequest
	}
	id, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || id < 0 {
		return Request{}, ErrRequest
	}
	host, err := Hostname(fields[2])
	if err != nil {
		return Request{}, err
	}
	email := fields[3]
	if email != "-" {
		if len(email) > 255 || strings.Count(email, "@") != 1 || strings.ContainsAny(email, " \t\r\n/\\") {
			return Request{}, ErrRequest
		}
	} else {
		email = ""
	}
	req.Surface = fields[0]
	req.ResellerID = id
	req.Hostname = host
	req.Email = email
	return req, nil
}

func (r Request) Line() string {
	email := r.Email
	if email == "" {
		email = "-"
	}
	line := r.Surface + " " + strconv.FormatInt(r.ResellerID, 10) + " " + r.Hostname + " " + email
	if r.Renew {
		return "renew " + line
	}
	return line
}

func Hostname(value string) (string, error) {
	text := strings.ToLower(strings.TrimSpace(strings.TrimRight(value, ".")))
	if text == "" || len(text) > 255 || net.ParseIP(text) != nil || strings.Contains(text, "..") || strings.ContainsAny(text, " \t\r\n/\\:@") {
		return "", ErrRequest
	}
	for _, label := range strings.Split(text, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", ErrRequest
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", ErrRequest
			}
		}
	}
	if strings.Count(text, ".") < 1 || strings.HasSuffix(text, ".local") || strings.HasSuffix(text, ".localhost") {
		return "", ErrRequest
	}
	return text, nil
}

const (
	issueRateLimit  = "Let's Encrypt rate limit — wait and try again, or use a manual certificate"
	issueDNS        = "DNS does not point this domain at this server yet"
	issuePortBusy   = "automatic SSL could not bind TCP port 80 — free the port so Apadana can serve HTTP validation"
	issuePortPublic = "port 80 must be reachable from the internet for automatic certificates"
	issuePortReach  = "automatic SSL validation could not reach this panel on TCP port 80 — check DNS, the host and provider firewalls, and proxy settings"
	issueACME       = "Let's Encrypt could not complete validation — check DNS and public TCP port 80, or upload a certificate"
	issueTimeout    = "certificate request timed out"
	issueAPTUpdate  = "could not refresh the package index for Certbot — check configured repositories and outbound connectivity"
	issueAPTInstall = "could not install Certbot from the configured package repositories"
	issueCertFiles  = "Certbot completed but the certificate or private key file is missing"
	IssueCertPair   = "Certbot returned a certificate and private key that could not be loaded as a matching pair"
	issueCertHost   = "the issued certificate does not match the requested hostname"
	IssueHelper     = "the automatic certificate helper is unavailable; check the local node and port 80"
	issuePrepare    = "could not prepare the certificate challenge files — check panel storage permissions and free space"
	issueCAA        = "DNS CAA records do not allow Let's Encrypt — allow letsencrypt.org and retry"
	issueOutbound   = "the panel could not contact Let's Encrypt — check outbound DNS and HTTPS"
	issueSave       = "could not store the issued certificate — check panel storage permissions and free space"
	issueCertDates  = "the issued certificate is expired or not yet valid — check the server clock"
)

func PublicError(detail string) string {
	switch detail {
	case issueRateLimit, issueDNS, issuePortBusy, issuePortReach, issuePortPublic, issueACME, issueTimeout, issueAPTUpdate, issueAPTInstall, issueCertFiles, IssueCertPair, issueCertHost, issueCertDates, IssueHelper, issuePrepare, issueCAA, issueOutbound, issueSave:
		return detail
	}
	lower := strings.ToLower(detail)
	switch {
	case strings.Contains(lower, "caa record") || strings.Contains(lower, "caa error") || strings.Contains(lower, ":caa") || strings.Contains(lower, "caa forbids"):
		return issueCAA
	case strings.Contains(lower, "name resolution") || strings.Contains(lower, "connection reset") || strings.Contains(lower, "new connection") || strings.Contains(lower, "max retries exceeded") || strings.Contains(lower, "network is unreachable"):
		return issueOutbound
	case strings.Contains(lower, "too many certificates") || strings.Contains(lower, "rate limit"):
		return issueRateLimit
	case strings.Contains(lower, "nxdomain") || strings.Contains(lower, "dns problem") || strings.Contains(lower, "servfail") || strings.Contains(lower, "does not resolve"):
		return issueDNS
	case strings.Contains(lower, "could not serve the validation file"):
		return issuePortReach
	case strings.Contains(lower, "unauthorized") || strings.Contains(lower, "invalid response"):
		return issueACME
	case strings.Contains(lower, "timeout during connect") || strings.Contains(lower, "likely firewall problem"):
		return issuePortReach
	case strings.Contains(lower, "port 80"):
		return issuePortPublic
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "timed out"):
		return issueTimeout
	default:
		return issueACME
	}
}
