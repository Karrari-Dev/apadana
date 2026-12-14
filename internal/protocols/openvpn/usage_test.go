package openvpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"apadana.local/apadana/internal/domain/accounting"
)

const (
	usageClient = "11111111-1111-4111-8111-111111111111"
	otherClient = "22222222-2222-4222-8222-222222222222"
)

func TestStatusUsageUsesReceivedAsUpload(t *testing.T) {
	body := "" +
		"TITLE,OpenVPN 2.5.11\n" +
		"HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID,Data Channel Cipher\n" +
		"CLIENT_LIST," + usageClient + ",127.0.0.1:9,10.77.20.2,,19265,261631,2026-11-13 12:00:00,1,UNDEF,10,0,AES-256-GCM\n" +
		"HEADER,ROUTING_TABLE,Virtual Address,Common Name,Real Address,Last Ref,Last Ref (time_t)\n" +
		"ROUTING_TABLE,10.77.20.2," + usageClient + ",127.0.0.1:9,2026-11-13 12:00:00,1\n" +
		"END\n"
	id, upload, download, found, err := parseStatusUsage(body, usageClient)
	if err != nil || !found || id != "10" || upload != 19265 || download != 261631 {
		t.Fatal("received bytes were not counted as upload")
	}
	pending := strings.Replace(body, "ROUTING_TABLE,10.77.20.2", "CLIENT_LIST,"+usageClient+",127.0.0.1:10,,,2285,2015,2026-11-13 12:00:01,2,UNDEF,11,0,AES-256-GCM\nROUTING_TABLE,10.77.20.2", 1)
	pendingRows, err := parseStatusClients(pending, usageClient)
	if err != nil || len(pendingRows) != 1 || pendingRows[0].upload != 19265 {
		t.Fatal("a client still in authentication was counted as a session")
	}
	_, _, _, found, err = parseStatusUsage(body, otherClient)
	if err != nil || found {
		t.Fatal("missing client invented usage")
	}

	swapped := "HEADER,CLIENT_LIST,Common Name,Bytes Sent,Bytes Received,Client ID\nCLIENT_LIST," + usageClient + ",5,9,4\nEND\n"
	_, upload, download, found, err = parseStatusUsage(swapped, usageClient)
	if err != nil || !found || upload != 9 || download != 5 {
		t.Fatal("usage followed column order instead of the header names")
	}

	ambiguous := body + "CLIENT_LIST," + usageClient + ",127.0.0.1:9,10.77.20.3,,1,2,2026-11-13 12:00:00,1,UNDEF,11,1,AES-256-GCM\n"
	if _, _, _, _, err = parseStatusUsage(ambiguous, usageClient); err == nil || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatal("ambiguous usage exposed the status")
	}
	rows, err := parseStatusClients(ambiguous, usageClient)
	if err != nil || len(rows) != 2 || rows[0].id != "100000010" || rows[1].id != "100000011" {
		t.Fatal("two devices were not kept as separate rows")
	}
	totalUp, totalDown, err := projectLiveUsage(nil, usageClient, rows)
	if err != nil || totalUp != 19266 || totalDown != 261633 {
		t.Fatal("two devices were not added together")
	}
	stored := []usageRow{{name: usageClient, id: "100000010", upload: 19265, download: 261631}}
	totalUp, totalDown, err = projectLiveUsage(stored, usageClient, rows)
	if err != nil || totalUp != 19266 || totalDown != 261633 {
		t.Fatal("the stored device was counted twice")
	}
	restarted := "HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID,Data Channel Cipher\n" +
		"CLIENT_LIST," + usageClient + ",127.0.0.1:9,10.77.20.2,,7,8,2026-11-13 13:00:00,1796660000,UNDEF,10,0,AES-256-GCM\nEND\n"
	again, err := parseStatusClients(restarted, usageClient)
	if err != nil || len(again) != 1 {
		t.Fatal("restarted session was not read")
	}
	totalUp, totalDown, err = projectLiveUsage(stored, usageClient, again)
	if err != nil || totalUp != 19272 || totalDown != 261639 {
		t.Fatal("a reused client id after a daemon restart replaced the stored session")
	}
	if _, _, _, _, err = parseStatusUsage("CLIENT_LIST,"+usageClient+",203.0.113.5:9,1,2\n", usageClient); err == nil || strings.Contains(err.Error(), "203.0.113.5") {
		t.Fatal("malformed usage exposed an address")
	}
}

func TestCommitUsageKeepsTheFinalTotal(t *testing.T) {
	dir := t.TempDir()
	first, err := commitSessionUsage(dir, usageClient, "0", 100, 40)
	if err != nil || first.Terminal || first.Lifetime != usageClient || first.Sequence != 1 || first.UploadBytes != 100 || first.DownloadBytes != 40 {
		t.Fatal("first sample was not recorded")
	}
	opened, err := accounting.Advance(nil, first)
	if err != nil || opened.Credit.UploadBytes != 100 || opened.Credit.DownloadBytes != 40 {
		t.Fatal("first sample was not a valid counter")
	}
	same, err := commitSessionUsage(dir, usageClient, "0", 100, 40)
	if err != nil || same != first {
		t.Fatal("the same reading was stored twice")
	}
	if _, err = commitSessionUsage(dir, usageClient, "0", 99, 40); err == nil {
		t.Fatal("usage decreased")
	}
	kept, ok, err := recordedSample(dir, usageClient)
	if err != nil || !ok || kept != first {
		t.Fatal("a decrease replaced the final sample")
	}
	raised, err := commitSessionUsage(dir, usageClient, "0", 110, 40)
	if err != nil || raised.UploadBytes != 110 || raised.Sequence != 2 {
		t.Fatal("a later reading of the same connection was rejected")
	}
	second, err := commitSessionUsage(dir, usageClient, "7", 5, 7)
	if err != nil || second.UploadBytes != 115 || second.DownloadBytes != 47 || second.Terminal {
		t.Fatal("a new session replaced the final sample")
	}
	moved, err := accounting.Advance(&raised, second)
	if err != nil || moved.Stale || moved.Credit.UploadBytes != 5 || moved.Credit.DownloadBytes != 7 {
		t.Fatal("the added session was not monotonic")
	}
	other, err := commitSessionUsage(dir, otherClient, "0", 3, 4)
	if err != nil || other.UploadBytes != 3 || other.DownloadBytes != 4 {
		t.Fatal("another client changed this total")
	}
	kept, ok, err = recordedSample(dir, usageClient)
	if err != nil || !ok || kept != second {
		t.Fatal("another client replaced this total")
	}
	if _, ok, err = recordedSample(dir, "33333333-3333-4333-8333-333333333333"); err != nil || ok {
		t.Fatal("an absent client became zero")
	}
}

func TestProjectUsageAddsTheLiveSession(t *testing.T) {
	rows := []usageRow{{name: usageClient, id: "1", upload: 10, download: 4}}
	upload, download, err := projectUsage(rows, usageClient, "2", 3, 1, true)
	if err != nil || upload != 13 || download != 5 {
		t.Fatal("the live session was not added")
	}
	upload, download, err = projectUsage(rows, usageClient, "1", 12, 4, true)
	if err != nil || upload != 12 || download != 4 {
		t.Fatal("the same session was counted twice")
	}
	if _, _, err = projectUsage(rows, usageClient, "1", 9, 4, true); err == nil {
		t.Fatal("a live decrease was accepted")
	}
}

func TestDisconnectCountersRaiseTheStoredSession(t *testing.T) {
	dir := t.TempDir()
	first := "170000000000000004"
	second := "170000100000000008"
	if _, err := commitSessionUsage(dir, usageClient, first, 100, 40); err != nil {
		t.Fatal("fixture")
	}
	if _, err := commitSessionUsage(dir, usageClient, second, 10, 10); err != nil {
		t.Fatal("fixture")
	}
	final := filepath.Join(dir, "final", usageClient)
	if err := os.MkdirAll(final, 0700); err != nil {
		t.Fatal("fixture")
	}
	if err := os.WriteFile(filepath.Join(final, "1700000000-10x8x0x2"), []byte("130 55\n"), 0600); err != nil {
		t.Fatal("fixture")
	}
	if err := os.WriteFile(filepath.Join(final, "1700001000-10x8x0x3"), []byte("15 12\n"), 0600); err != nil {
		t.Fatal("fixture")
	}
	live := []usageRow{{name: usageClient, id: second, upload: 12, download: 11}}
	if err := absorbOpenVPNFinal(dir, usageClient, live); err != nil {
		t.Fatal("final counters were rejected")
	}
	sample, ok, err := recordedSample(dir, usageClient)
	if err != nil || !ok || sample.UploadBytes != 140 || sample.DownloadBytes != 65 {
		t.Fatal("the ended session did not get its final counters while another device stayed live")
	}
	if _, statErr := os.Lstat(filepath.Join(final, "1700000000-10x8x0x2")); !os.IsNotExist(statErr) {
		t.Fatal("final counters stayed after they were stored")
	}
	if _, statErr := os.Lstat(filepath.Join(final, "1700001000-10x8x0x3")); statErr != nil {
		t.Fatal("the counters of a live session were consumed")
	}
	if err = absorbOpenVPNFinal(dir, usageClient, nil); err != nil {
		t.Fatal("the second final was rejected")
	}
	sample, ok, err = recordedSample(dir, usageClient)
	if err != nil || !ok || sample.UploadBytes != 145 || sample.DownloadBytes != 67 {
		t.Fatal("the second session did not get its final counters")
	}
	if err = os.WriteFile(filepath.Join(final, "1700002000-10x8x0x4"), []byte("7 9\n"), 0600); err != nil {
		t.Fatal("fixture")
	}
	if err = absorbOpenVPNFinal(dir, usageClient, nil); err != nil {
		t.Fatal("a session that ended before any sample was rejected")
	}
	sample, ok, err = recordedSample(dir, usageClient)
	if err != nil || !ok || sample.UploadBytes != 152 || sample.DownloadBytes != 76 {
		t.Fatal("a session that ended before any sample was lost")
	}
	if err = os.WriteFile(filepath.Join(final, "1700000000-10x8x0x2"), []byte("1 1\n"), 0600); err != nil {
		t.Fatal("fixture")
	}
	if err = absorbOpenVPNFinal(dir, usageClient, nil); err != nil {
		t.Fatal("a lower final made an error")
	}
	if sample, _, _ = recordedSample(dir, usageClient); sample.UploadBytes != 152 || sample.DownloadBytes != 76 {
		t.Fatal("a lower final replaced stored counters")
	}
}
