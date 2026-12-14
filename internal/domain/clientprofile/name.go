package clientprofile

import "apadana.local/apadana/internal/domain/command"

const (
	OpenVPNExtension = ".ovpn"
	L2TPExtension    = ".l2tp.txt"
	storageLimit     = 80
)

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
