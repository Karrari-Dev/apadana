package httpapi

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"apadana.local/apadana/internal/panel/apikey"
)

const websocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

var liveRecheck = 15 * time.Second

func LiveSocket(handler http.Handler, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, 405, "method not allowed")
		return
	}
	topic := strings.TrimPrefix(r.URL.Path, "/api/v1/realtime/")
	switch topic {
	case "dashboard", "sessions", "nodes", "traffic", "users", "logs":
	default:
		writeError(w, 404, "not found")
		return
	}
	settings, ok := handler.(*panelSettingsHandler)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	still, ok := settings.liveCaller(w, r, realtimeScope(topic))
	if !ok {
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if !headerIs(r, "Upgrade", "websocket") || !headerIs(r, "Connection", "Upgrade") || key == "" || len(key) > 128 {
		writeError(w, 400, "websocket required")
		return
	}
	hijack, ok := w.(http.Hijacker)
	if !ok {
		writeError(w, 503, "realtime unavailable")
		return
	}
	conn, buf, err := hijack.Hijack()
	if err != nil {
		return
	}
	sum := sha1.Sum([]byte(key + websocketGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	if _, err = io.WriteString(buf, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n"); err != nil {
		_ = conn.Close()
		return
	}
	if err = buf.Flush(); err != nil {
		_ = conn.Close()
		return
	}
	go holdSocket(conn, still)
}

func headerIs(r *http.Request, name, want string) bool {
	for _, value := range r.Header.Values(name) {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), want) {
				return true
			}
		}
	}
	return false
}

func holdSocket(conn net.Conn, still func(context.Context) bool) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Time{})
	done := make(chan struct{})
	defer close(done)
	go watchSocket(conn, still, done)
	reader := bufio.NewReaderSize(conn, 512)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		header := make([]byte, 2)
		if _, err := io.ReadFull(reader, header); err != nil {
			return
		}
		opcode := header[0] & 0x0f
		if header[1]&0x80 == 0 {
			return
		}
		length := int(header[1] & 0x7f)
		switch length {
		case 126:
			extra := make([]byte, 2)
			if _, err := io.ReadFull(reader, extra); err != nil {
				return
			}
			length = int(extra[0])<<8 | int(extra[1])
		case 127:
			return
		}
		if length < 0 || length > 4096 {
			return
		}
		mask := make([]byte, 4)
		payload := make([]byte, length)
		if _, err := io.ReadFull(reader, mask); err != nil {
			return
		}
		if _, err := io.ReadFull(reader, payload); err != nil {
			return
		}
		if opcode == 8 {
			return
		}
		if opcode == 9 {
			frame := []byte{0x8a, byte(length)}
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
			frame = append(frame, payload...)
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Write(frame); err != nil {
				return
			}
		}
	}
}

func watchSocket(conn net.Conn, still func(context.Context) bool, done <-chan struct{}) {
	ticker := time.NewTicker(liveRecheck)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			ok := still(ctx)
			cancel()
			if !ok {
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				_, _ = conn.Write([]byte{0x88, 0x02, 0x03, 0xf0})
				_ = conn.Close()
				return
			}
		}
	}
}

func (h *panelSettingsHandler) liveCaller(w http.ResponseWriter, r *http.Request, scope string) (func(context.Context) bool, bool) {
	if h.allow != nil {
		if !h.allow(r, false) {
			writeError(w, 401, "authentication required")
			return nil, false
		}
		allow, held := h.allow, r.Clone(context.Background())
		return func(ctx context.Context) bool { return allow(held.WithContext(ctx), false) }, true
	}
	access, err := takeCaller(r.Context(), r)
	if err != nil {
		writeAuthGate(w, err)
		return nil, false
	}
	defer clear(access.proof.raw[:])
	if access.keyID != 0 {
		if !access.allow(scope) {
			writeError(w, 403, "insufficient scope")
			return nil, false
		}
		secret, _ := apiKeyMaterial(r)
		return func(ctx context.Context) bool {
			gate := keyGate
			if gate == nil {
				return false
			}
			principal, err := gate.Authenticate(ctx, secret)
			if errors.Is(err, apikey.ErrLimited) {
				return true
			}
			return err == nil && principal.ID == access.keyID && (caller{admin: principal.Admin, keyID: principal.ID, scopes: principal.Scopes}).allow(scope)
		}, true
	}
	if h.ids == nil {
		writeError(w, 401, "authentication required")
		return nil, false
	}
	admin, err := h.ids.Authenticate(r.Context(), access.proof.hash)
	if err != nil || !sessionAdmitted(r.Host, admin.Role, admin.ID) {
		writeError(w, 401, "authentication required")
		return nil, false
	}
	ids, hash, host := h.ids, access.proof.hash, r.Host
	return func(ctx context.Context) bool {
		current, err := ids.Authenticate(ctx, hash)
		return err == nil && current.ID == admin.ID && sessionAdmitted(host, current.Role, current.ID)
	}, true
}
