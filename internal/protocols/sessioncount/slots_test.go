package sessioncount

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAssignGivesEachHandshakeItsOwnSeat(t *testing.T) {
	peers := []Peer{
		{Key: key(1), User: "alice", Address: "10.0.0.2", Cap: 2, Handshake: 1150},
		{Key: key(2), User: "alice", Address: "10.0.0.3", Cap: 2, Handshake: 1190},
	}
	open, stop, slots := Assign(peers, nil, 1200)
	if len(open) != 2 || len(stop) != 0 || len(slots) != 2 {
		t.Fatalf("two fresh peers did not fill two seats: %d %d %d", len(open), len(stop), len(slots))
	}
	_, stop, slots = Assign(peers, map[string]int{"alice": 1}, 1200)
	if len(stop) != 1 || stop[0].Key != key(2) || len(slots) != 1 || slots[0].Key != key(1) {
		t.Fatal("the newer handshake was not the one stopped")
	}
	open, stop, slots = Assign([]Peer{
		{Key: key(1), User: "alice", Address: "10.0.0.2", Cap: 2},
		{Key: key(2), User: "alice", Address: "10.0.0.3", Cap: 2},
	}, nil, 1200)
	if len(open) != 2 || len(stop) != 0 || len(slots) != 0 {
		t.Fatal("a profile without a handshake took a seat")
	}
	_, stop, _ = Assign([]Peer{
		{Key: key(1), User: "alice", Address: "10.0.0.2", Cap: 0, Handshake: 1150},
		{Key: key(2), User: "alice", Address: "10.0.0.3", Cap: 0, Handshake: 1190},
	}, map[string]int{"alice": 5}, 1200)
	if len(stop) != 0 {
		t.Fatal("unlimited account stopped a peer")
	}
}

func TestSessionFilesRoundTrip(t *testing.T) {
	dir := t.TempDir()
	peers := []Peer{{Key: key(4), User: "alice", Address: "10.0.0.2", Cap: 2}}
	if err := WriteSessionFiles(dir, peers, map[string]int{"alice": 1, "bob": 0}); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(dir, "peers"))
	if err != nil {
		t.Fatal(err)
	}
	parsed := ParsePeers(string(body))
	if len(parsed) != 1 || parsed[0].User != "alice" || parsed[0].Cap != 2 || parsed[0].Address != "10.0.0.2" {
		t.Fatalf("peer file %#v", parsed)
	}
	extra, err := os.ReadFile(filepath.Join(dir, "elsewhere", "alice"))
	if err != nil || string(extra) != "1\n" {
		t.Fatalf("elsewhere %q %v", extra, err)
	}
	if _, err = os.Stat(filepath.Join(dir, "elsewhere", "bob")); !os.IsNotExist(err) {
		t.Fatal("zero elsewhere was written")
	}
	wide := []Peer{{Key: key(5), User: "alice", Address: "10.0.0.3", Cap: 9}}
	if err = WriteSessionFiles(dir, wide, nil); err != nil {
		t.Fatal(err)
	}
	body, err = os.ReadFile(filepath.Join(dir, "peers"))
	if err != nil {
		t.Fatal(err)
	}
	parsed = ParsePeers(string(body))
	if len(parsed) != 1 || parsed[0].Cap != 9 {
		t.Fatal("a cap above 8 was dropped")
	}
	_, stopped, seated := Assign([]Peer{
		{Key: key(1), User: "alice", Address: "10.0.0.2", Cap: 9, Handshake: 1150},
		{Key: key(2), User: "alice", Address: "10.0.0.3", Cap: 9, Handshake: 1190},
	}, map[string]int{"alice": 8}, 1200)
	if len(seated) != 1 || len(stopped) != 1 {
		t.Fatal("a cap above 8 did not limit the seats")
	}
	if err = WriteLive(filepath.Join(dir, "live"), parsed); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "live", "alice"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("live files %v %v", entries, err)
	}
}

func TestSeatReleasesWhenTheClientStops(t *testing.T) {
	track := NewTracker()
	start := time.Unix(1_000, 0)
	peers := []Peer{
		{Key: key(1), User: "alice", Address: "10.0.0.2", Cap: 1, Handshake: start.Unix(), RX: 40, HaveRX: true, Endpoint: true},
	}
	held := track.Seat(peers, start)
	if held[0].Handshake == 0 {
		t.Fatal("a new handshake did not take a seat")
	}
	later := start.Add(ReleaseAfter)
	held = track.Seat(peers, later)
	if held[0].Handshake != 0 {
		t.Fatal("the seat was still held ten seconds after traffic stopped")
	}
	_, _, slots := Assign(held, nil, later.Unix())
	if len(slots) != 0 {
		t.Fatal("a released peer was still counted")
	}
}

func TestSeatStaysWhileTrafficMoves(t *testing.T) {
	track := NewTracker()
	start := time.Unix(2_000, 0)
	peer := Peer{Key: key(3), User: "alice", Address: "10.0.0.2", Cap: 1, Handshake: start.Unix(), RX: 10, HaveRX: true, Endpoint: true}
	if track.Seat([]Peer{peer}, start)[0].Handshake == 0 {
		t.Fatal("first sample missed the seat")
	}
	peer.RX = 80
	peer.Handshake = start.Add(25 * time.Second).Unix()
	held := track.Seat([]Peer{peer}, start.Add(25*time.Second))
	if held[0].Handshake == 0 {
		t.Fatal("moving traffic released the seat")
	}
}

func TestSeatReleasesWhenTheAddressDisappears(t *testing.T) {
	track := NewTracker()
	start := time.Unix(3_000, 0)
	peer := Peer{Key: key(5), User: "alice", Address: "10.0.0.2", Cap: 1, Handshake: start.Unix(), RX: 10, HaveRX: true, Endpoint: true}
	track.Seat([]Peer{peer}, start)
	peer.Endpoint = false
	held := track.Seat([]Peer{peer}, start.Add(time.Second))
	if held[0].Handshake != 0 {
		t.Fatal("a peer with no client address kept its seat")
	}
}

func TestParseDumpKeepsTheHandshakeAndReceivedBytes(t *testing.T) {
	line := key(1) + " " + key(2) + " 203.0.113.8:51820 10.0.0.2/32 1000 40 8 0\n"
	line += "iface-header not-a-key\n"
	line += key(3) + " " + key(4) + " (none) 10.0.0.3/32 1000 1 1 off\n"
	parsed := ParseDump(line)
	sample, ok := parsed[key(1)]
	if !ok || !sample.Endpoint || sample.Handshake != 1000 || sample.RX != 40 || sample.Keepalive != 0 {
		t.Fatalf("sample %#v", sample)
	}
	quiet := parsed[key(3)]
	if quiet.Endpoint {
		t.Fatal("a missing address was treated as present")
	}
}

func key(b byte) string {
	raw := make([]byte, 32)
	raw[0] = b
	return base64.StdEncoding.EncodeToString(raw)
}
