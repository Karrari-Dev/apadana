package httpapi

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLiveSocketRequiresASession(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/realtime/sessions", nil)
	request.Header.Set("Upgrade", "websocket")
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	response := httptest.NewRecorder()
	LiveSocket(&panelSettingsHandler{}, response, request)
	if response.Code != 401 {
		t.Fatal("an anonymous socket was accepted")
	}
}

func liveSocketStatus(t *testing.T, handler http.Handler, token string) string {
	t.Helper()
	status, _, _ := openLiveSocket(t, handler, token)
	return status
}

func openLiveSocket(t *testing.T, handler http.Handler, token string) (string, *bufio.Reader, net.Conn) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { LiveSocket(handler, w, r) }))
	t.Cleanup(server.Close)
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	host := strings.TrimPrefix(server.URL, "http://")
	request := "GET /api/v1/realtime/sessions HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: Bearer " + token + "\r\n\r\n"
	if _, err = conn.Write([]byte(request)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	status, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	return status, reader, conn
}

func TestLiveSocketRejectsAnUnknownToken(t *testing.T) {
	e := authDatabase(t)
	authSetup(t, e)
	handler := &panelSettingsHandler{ids: e.store}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	if status := liveSocketStatus(t, handler, base64.RawURLEncoding.EncodeToString(raw[:])); !strings.Contains(status, "401") {
		t.Fatal("a token without a session opened the live socket:", status)
	}
}

func TestLiveSocketStaysOpenForASession(t *testing.T) {
	e := authDatabase(t)
	token, _ := authSetup(t, e)
	handler := &panelSettingsHandler{ids: e.store}
	if status := liveSocketStatus(t, handler, token); !strings.Contains(status, "101") {
		t.Fatal("the live socket did not open:", status)
	}
}

func TestHostStatusAndJournalRequireAnAdminSession(t *testing.T) {
	e := authDatabase(t)
	token, _ := authSetup(t, e)
	handler := &panelSettingsHandler{ids: e.store, origin: e.server.URL}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	call := func(path, bearer string, serve func(http.Handler, http.ResponseWriter, *http.Request)) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = mustHost(t, e.server.URL)
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("Authorization", "Bearer "+bearer)
		rec := httptest.NewRecorder()
		serve(handler, rec, req)
		return rec.Code
	}
	forged := base64.RawURLEncoding.EncodeToString(raw[:])
	if code := call("/api/v1/system/host", forged, HostStatus); code != 401 {
		t.Fatal("host status answered a token without a session:", code)
	}
	if code := call("/api/v1/system/services/openvpn/journal", forged, HandleServiceJournal); code != 401 {
		t.Fatal("service journal answered a token without a session:", code)
	}
	if code := call("/api/v1/system/host", token, HostStatus); code != 200 {
		t.Fatal("host status refused the admin session:", code)
	}
	if code := call("/api/v1/system/services/openvpn/journal", token, HandleServiceJournal); code != 200 {
		t.Fatal("service journal refused the admin session:", code)
	}
}

func TestLiveSocketClosesWhenTheSessionEnds(t *testing.T) {
	previous := liveRecheck
	liveRecheck = 50 * time.Millisecond
	t.Cleanup(func() { liveRecheck = previous })
	e := authDatabase(t)
	token, _ := authSetup(t, e)
	handler := &panelSettingsHandler{ids: e.store}
	status, reader, conn := openLiveSocket(t, handler, token)
	if !strings.Contains(status, "101") {
		t.Fatal("the live socket did not open:", status)
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	proof, err := parseAuthToken(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err = reader.ReadByte(); err == nil {
		t.Fatal("the live socket sent a frame while the session was valid")
	}
	_ = conn.SetReadDeadline(time.Time{})
	if err = e.store.Logout(e.ctx, proof.hash); err != nil {
		t.Fatal(err)
	}
	closed := make(chan []byte, 1)
	go func() {
		body, _ := io.ReadAll(reader)
		closed <- body
	}()
	select {
	case body := <-closed:
		if !bytes.Contains(body, []byte{0x88, 0x02, 0x03, 0xf0}) {
			t.Fatal("the socket closed without a policy close frame", body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the live socket stayed open after logout")
	}
}
