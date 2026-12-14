package wgservice_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/httpapi"
	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/resellersvc"
	"apadana.local/apadana/internal/panel/users"
	"apadana.local/apadana/internal/panel/wgservice"
	"apadana.local/apadana/internal/protocols/openvpn"

	"github.com/jackc/pgx/v5/pgxpool"
)

func resellerSession(t *testing.T, pool *pgxpool.Pool, ctx context.Context, username string) [32]byte {
	t.Helper()
	ids, err := identity.NewStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := ids.Credential(ctx, username)
	if err != nil {
		t.Fatal(err)
	}
	var token [32]byte
	if _, err = rand.Read(token[:]); err != nil {
		t.Fatal(err)
	}
	if _, err = ids.Login(ctx, cred, token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return token
}

func TestProofResellerSubscriptionPort(t *testing.T) {
	service, pool, ctx, token, _ := wgservice.ProofBundle(t)
	shops, err := resellersvc.Open(pool, "https://panel.example.test:8443")
	if err != nil {
		t.Fatal(err)
	}
	hash, err := resellersvc.HashPassword(ctx, "Shoppass1")
	if err != nil {
		t.Fatal(err)
	}
	leftPanel, leftSub := 19271, 19272
	rightPanel, rightSub := 19281, 19282
	left, err := shops.Create(ctx, hash, resellersvc.Record{
		Username: "subshop", Password: "Shoppass1", Protocols: []string{"wireguard"},
		PanelPort: &leftPanel, SubPort: &leftSub,
	})
	if err != nil {
		t.Fatal(err)
	}
	right, err := shops.Create(ctx, hash, resellersvc.Record{
		Username: "othersub", Password: "Shoppass1", Protocols: []string{"wireguard"},
		PanelPort: &rightPanel, SubPort: &rightSub,
	})
	if err != nil {
		t.Fatal(err)
	}
	if right.ID == left.ID {
		t.Fatal(right.ID)
	}
	if _, err = shops.SaveSubBrand(ctx, left.ID, "Left Shop", "welcome", "help", "https://example.com"); err != nil {
		t.Fatal(err)
	}
	makeUser := func(name, shop string, op int) users.Account {
		t.Helper()
		created, err := service.Create(ctx, resellerSession(t, pool, ctx, shop), fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012d", op), wgservice.CreateInput{
			Username: name, Active: true, NodeIDs: []int64{1},
			Policy: users.Policy{ConnectionMode: "unlimited", WireGuardEnabled: true, ExpiryType: "none"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return created.Account
	}
	first := makeUser("SubUserLeft", "subshop", 9101)
	second := makeUser("SubUserRight", "othersub", 9102)
	leftLink, err := service.SubscriptionLink(ctx, token, first.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	rightLink, err := service.SubscriptionLink(ctx, token, second.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	page, err := httpapi.NewSubscriptionHandler(service, "http://127.0.0.1:18443")
	if err != nil {
		t.Fatal(err)
	}
	httpapi.SetSubscriptionResellerLook(page, func(ctx context.Context) (map[string]any, bool) {
		id, ok := wgservice.SubscriptionOwner(ctx)
		if !ok {
			return nil, false
		}
		view, viewErr := shops.SubAppearance(ctx, id)
		if viewErr != nil {
			return nil, false
		}
		return view, true
	})
	serveCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go shops.ServeSubscriptions(serveCtx, "127.0.0.1:1", page)
	leftURL := "http://127.0.0.1:" + strconv.Itoa(leftSub) + "/api/v1/sub/" + leftLink.Token
	body := waitSub(t, leftURL, 200)
	if !strings.Contains(body, "Left Shop") || !strings.Contains(body, first.Username) {
		t.Fatal(body)
	}
	other := httpGet(t, "http://127.0.0.1:"+strconv.Itoa(leftSub)+"/api/v1/sub/"+rightLink.Token)
	if other.StatusCode != 404 {
		payload, _ := io.ReadAll(io.LimitReader(other.Body, 4096))
		_ = other.Body.Close()
		t.Fatal(other.StatusCode, string(payload))
	}
	_ = other.Body.Close()
	if _, err = pool.Exec(ctx, `UPDATE resellers SET sub_port=NULL WHERE id=$1`, left.ID); err != nil {
		t.Fatal(err)
	}
	if !waitGone(t, leftURL) {
		t.Fatal("removed port still answered")
	}
	if _, err = pool.Exec(ctx, `UPDATE resellers SET sub_port=$2 WHERE id=$1`, left.ID, leftSub); err != nil {
		t.Fatal(err)
	}
	body = waitSub(t, leftURL, 200)
	if !strings.Contains(body, "Left Shop") {
		t.Fatal(body)
	}
}

func TestProofOpenVPNExpiringRenewsWhenDue(t *testing.T) {
	service, pool, ctx, token, key := wgservice.ProofBundle(t)
	created, err := service.Create(ctx, token, fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012d", 9201), wgservice.CreateInput{
		Username: "ExpireVPN", Active: true, NodeIDs: []int64{1},
		Policy: users.Policy{ConnectionMode: "unlimited", WireGuardEnabled: true, OpenVPNEnabled: true, ExpiryType: "none"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(ctx, `SELECT a.node_id::text, a.generation, a.credential_revision, a.certificate_id::text, a.certificate_version, a.password_id::text, a.password_version, a.key_id::text, u.authority_id::text
		FROM openvpn_accounts a
		JOIN openvpn_authorities u ON u.node_id=a.node_id
		WHERE a.user_resource_id=$1 ORDER BY a.node_id`, created.Account.ResourceID)
	if err != nil {
		t.Fatal(err)
	}
	type issuedAccount struct {
		node, certificateID, passwordID, keyID, authorityID       string
		generation, revision, certificateVersion, passwordVersion int64
	}
	var accounts []issuedAccount
	for rows.Next() {
		var item issuedAccount
		if err = rows.Scan(&item.node, &item.generation, &item.revision, &item.certificateID, &item.certificateVersion, &item.passwordID, &item.passwordVersion, &item.keyID, &item.authorityID); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		accounts = append(accounts, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	issuedAt := time.Now().UTC().Add(-700 * 24 * time.Hour)
	var revision int64
	var node string
	for _, item := range accounts {
		if revision == 0 {
			revision = item.revision
		}
		node = item.node
		authorityMaterial := openvpn.AuthorityMaterial{KeyID: item.keyID, NodeID: item.node, AuthorityID: item.authorityID, Generation: 1, Revision: 1, Version: 1, Now: issuedAt}
		sealedAuthority, err := openvpn.IssueAuthority(key, authorityMaterial, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Exec(ctx, `UPDATE openvpn_authorities SET nonce=$2, ciphertext=$3 WHERE node_id=$1`, item.node, sealedAuthority.Nonce[:], sealedAuthority.Ciphertext); err != nil {
			t.Fatal(err)
		}
		client := openvpn.Material{
			KeyID: item.keyID, NodeID: item.node, ResourceID: created.Account.ResourceID,
			Generation: item.generation, CredentialRevision: item.revision,
			CertificateID: item.certificateID, PasswordID: item.passwordID,
			CertificateVersion: item.certificateVersion, PasswordVersion: item.passwordVersion, Now: issuedAt,
		}
		issued, err := openvpn.IssueClient(key, sealedAuthority, authorityMaterial, client, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Exec(ctx, `UPDATE openvpn_accounts SET certificate_nonce=$3, certificate_ciphertext=$4 WHERE user_resource_id=$1 AND node_id=$2`, created.Account.ResourceID, item.node, issued.Certificate.Nonce[:], issued.Certificate.Ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	issuedNodes := len(accounts)
	if issuedNodes != 1 || node == "" {
		t.Fatal("certificates", issuedNodes, node)
	}
	items, err := service.ExpiringOpenVPN(ctx)
	if err != nil || len(items) != 1 || items[0].Username != "ExpireVPN" || items[0].Days > 90 {
		t.Fatal(items, err)
	}
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/openvpn/certificates/expiring", nil)
	req.Host = "127.0.0.1:18443"
	req.AddCookie(&http.Cookie{Name: "apadana_session", Value: base64.RawURLEncoding.EncodeToString(raw[:])})
	rec := httptest.NewRecorder()
	httpapi.ExpiringOpenVPN(service, nil, "http://127.0.0.1:18443", rec, req)
	if rec.Code != 401 || strings.Contains(rec.Body.String(), "ExpireVPN") || strings.Contains(rec.Body.String(), "certificate_days") {
		t.Fatal(rec.Code, rec.Body.String())
	}
	note := "renewed"
	changed, err := service.Change(ctx, token, fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012d", 9202), created.Account.ID, created.Account.Revision, wgservice.ChangeInput{Note: users.Field[*string]{Present: true, Value: &note}})
	if err != nil {
		t.Fatal(err)
	}
	if changed.Account.ID != created.Account.ID {
		t.Fatal("renewal change")
	}
	again, err := service.ExpiringOpenVPN(ctx)
	if err != nil || len(again) != 0 {
		t.Fatal(again, err)
	}
	var nextRevision int64
	if err = pool.QueryRow(ctx, `SELECT credential_revision FROM openvpn_accounts WHERE user_resource_id=$1 AND node_id=$2`, created.Account.ResourceID, node).Scan(&nextRevision); err != nil || nextRevision <= revision {
		t.Fatal(nextRevision, revision, err)
	}
}

func waitSub(t *testing.T, raw string, status int) string {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	var last int
	var body string
	for time.Now().Before(deadline) {
		response, err := http.Get(raw)
		if err == nil {
			last = response.StatusCode
			payload, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
			_ = response.Body.Close()
			body = string(payload)
			if response.StatusCode == status {
				return body
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal(raw, last, body)
	return ""
}

func waitGone(t *testing.T, raw string) bool {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		response, err := http.Get(raw)
		if err != nil {
			return true
		}
		_ = response.Body.Close()
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

func httpGet(t *testing.T, raw string) *http.Response {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		response, err := http.Get(raw)
		if err == nil {
			return response
		}
		last = err
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal(last)
	return nil
}
