package protocolsettings

import (
	"context"
	"strings"
	"sync"
	"time"

	"apadana.local/apadana/internal/domain/clientprofile"
)

var (
	configNamesMu sync.RWMutex
	configNames   = map[string]string{}
)

func configNameColumn(id string) (string, bool) {
	switch id {
	case "openvpn":
		return "openvpn_config_name", true
	case "wireguard":
		return "wireguard_config_name", true
	default:
		return "", false
	}
}

func ConfigName(id string) string {
	col, ok := configNameColumn(id)
	if !ok {
		return ""
	}
	if pskPool != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var value string
		err := pskPool.QueryRow(ctx, "SELECT "+col+" FROM panel_settings WHERE id=1").Scan(&value)
		if err == nil {
			configNamesMu.Lock()
			configNames[id] = value
			configNamesMu.Unlock()
			return value
		}
	}
	configNamesMu.RLock()
	value := configNames[id]
	configNamesMu.RUnlock()
	return value
}

func SetConfigName(id, value string) (bool, error) {
	col, ok := configNameColumn(id)
	if !ok {
		return false, invalid("config filename is only supported for OpenVPN and WireGuard")
	}
	if err := clientprofile.ValidateTemplate(value); err != nil {
		return false, invalid("Config filename template must be at most 64 characters without control characters")
	}
	cleaned := strings.TrimSpace(value)
	if current := ConfigName(id); current == cleaned {
		return false, nil
	}
	if pskPool != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, err := pskPool.Exec(ctx, "UPDATE panel_settings SET "+col+"=$1 WHERE id=1", cleaned); err != nil {
			return false, err
		}
	}
	configNamesMu.Lock()
	configNames[id] = cleaned
	configNamesMu.Unlock()
	return true, nil
}

func ResetConfigNamesForTest() {
	configNamesMu.Lock()
	configNames = map[string]string{}
	configNamesMu.Unlock()
}
