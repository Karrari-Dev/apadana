package panelapi

import (
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestPanelDoorReplaceLeavesTheNewServerCurrent(t *testing.T) {
	door := &panelDoor{}
	first := &http.Server{}
	second := &http.Server{}
	door.use(first)
	if !door.current(first) {
		t.Fatal("first")
	}
	old := door.replace(second)
	if old != first || door.current(first) || !door.current(second) {
		t.Fatal("replace")
	}
}

func TestPublicDoorOpensOnlyWhenTheAddressAccepts(t *testing.T) {
	previous := publicDoorWait
	publicDoorWait = 80 * time.Millisecond
	t.Cleanup(func() { publicDoorWait = previous })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || !publicDoorOpen("127.0.0.1", port) {
		t.Fatal("open door")
	}
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	if publicDoorOpen("127.0.0.1", port) || publicDoorOpen("127.0.0.1", 443) || publicDoorOpen("", port) {
		t.Fatal("closed door")
	}
}
