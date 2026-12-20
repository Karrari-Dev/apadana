package wgipc

import (
	"strings"

	"apadana.local/apadana/internal/app/sslhost"
)

var issueCertificate func(string) error
var runBackup func(string)

func backupCommand(body string) bool {
	parts := strings.Split(body, ":")
	if len(parts) == 2 && parts[0] == "create" && backupID(parts[1]) {
		return true
	}
	if len(parts) == 2 && (parts[0] == "commit" || parts[0] == "rollback" || parts[0] == "restart") && backupID(parts[1]) {
		return true
	}
	if len(parts) == 4 && parts[0] == "restore" && (parts[1] == "stored" || parts[1] == "upload") && backupID(parts[2]) && backupID(parts[3]) {
		return true
	}
	return false
}

func backupID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i, c := range id {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if c < '0' || (c > '9' && c < 'a') || c > 'f' {
				return false
			}
		}
	}
	return true
}

func SetBackup(fn func(string)) { runBackup = fn }

func SetCertificateIssue(fn func(string) error) { issueCertificate = fn }

func serveCertificate(body string) (string, error) {
	if issueCertificate == nil || body == "" {
		return "", ErrProtocol
	}
	err := issueCertificate(body)
	if strings.HasPrefix(body, sslhost.ImportPrefix) {
		if err != nil {
			return "error:" + sslhost.ImportCode(err), nil
		}
		return "active", nil
	}
	if err != nil {
		return "", err
	}
	return "pending", nil
}
