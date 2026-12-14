package panelapi

import (
	"context"
	"sync"
	"time"

	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/panel/protocolsettings"
)

var (
	listenerMu     sync.Mutex
	listenerClient *wgipc.Client
)

func setListenerClient(client *wgipc.Client) {
	listenerMu.Lock()
	listenerClient = client
	listenerMu.Unlock()
	if client != nil {
		protocolsettings.RefreshListeners()
	}
}

func requestBackup(ctx context.Context, body string) error {
	listenerMu.Lock()
	client := listenerClient
	listenerMu.Unlock()
	if client == nil {
		return wgipc.ErrUnavailable
	}
	return client.Backup(ctx, body)
}

func exchangeListener(id string, port, udp int, transport, content string) (string, error) {
	body := content
	if body == "" {
		body = transport
	}

	budget := 700 * time.Millisecond
	if content == "restart" || port > 0 || udp > 0 || content != "" {
		budget = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	listenerMu.Lock()
	client := listenerClient
	listenerMu.Unlock()
	if client == nil {
		return "", wgipc.ErrUnavailable
	}
	return client.Listener(ctx, id, port, udp, body)
}
