package wgservice

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"apadana.local/apadana/internal/panel/users"
)

func TestManagedPGOpenVPNSubscriptionServesTheClientFile(t *testing.T) {
	f := managedPG(t)
	managedOpenVPNKey(f)
	input := managedFiniteInput()
	input.Username = "WGSubLink"
	input.Policy.OpenVPNEnabled = true
	account := f.create(t, input).Account
	first, err := f.service.SubscriptionLink(f.ctx, f.token, account.ID, false)
	if err != nil || !subscriptionTokenText(first.Token) || first.Path != "/sub/"+first.Token {
		t.Fatal("the subscription link was not issued")
	}
	again, err := f.service.SubscriptionLink(f.ctx, f.token, account.ID, false)
	if err != nil || again.Token != first.Token || again.Path != first.Path {
		t.Fatal("a second read replaced the link")
	}
	if strings.Contains(fmt.Sprint(first), first.Token) {
		t.Fatal("the link was printed")
	}
	file, err := f.service.SubscriptionOpenVPN(f.ctx, first.Token, 0, false)
	if err != nil {
		t.Fatalf("the client file was not served: %v", err)
	}
	if !subscriptionFileOK(file, account.Username) {
		t.Fatal("the client file was not the sealed account")
	}
	if strings.Contains(fmt.Sprint(file), file.Password) || strings.Contains(file.Content, file.Password) {
		t.Fatal("the client file revealed the password")
	}
	page, err := f.service.SubscriptionPage(f.ctx, first.Token)
	if err != nil || page.Username != account.Username || page.NodeID != 1 || page.NodeName != "Main" || page.Address != "vpn.example.test" || page.Status != "active" || page.Reason != "active" || !page.Downloads || !subscriptionPageHas(page, "openvpn") || !subscriptionPageHas(page, "wireguard") {
		t.Fatalf("the subscription page was not the user's server: %v", err)
	}
	if _, err = f.service.SubscriptionOpenVPN(f.ctx, first.Token, 2, true); !errors.Is(err, ErrNotFound) {
		t.Fatal("another node was served")
	}
	if _, err = f.service.SubscriptionOpenVPN(f.ctx, strings.Repeat("ab", 32), 0, false); !errors.Is(err, ErrNotFound) {
		t.Fatal("a wrong token was served")
	}
	f.counts(t, map[string]int{"user_subscription_links": 1, "openvpn_accounts": 1, "openvpn_authorities": 1})
	f.complete(t, wgServicePGNodeOne)
	paused := mutationChange(t, f, account, mutationOperation(969), ChangeInput{Active: users.Field[bool]{Present: true, Value: false}}).Account
	pausedPage, err := f.service.SubscriptionPage(f.ctx, first.Token)
	if err != nil || pausedPage.Status != "disabled" || pausedPage.Reason != "user_disabled" || pausedPage.Downloads {
		t.Fatal("a stopped account still offered the file")
	}
	if _, err = f.service.SubscriptionOpenVPN(f.ctx, first.Token, 0, false); !errors.Is(err, ErrClosed) {
		t.Fatal("a stopped account still served the file")
	}
	f.complete(t, wgServicePGNodeOne)
	account = mutationChange(t, f, paused, mutationOperation(970), ChangeInput{Active: users.Field[bool]{Present: true, Value: true}}).Account
	f.complete(t, wgServicePGNodeOne)
	if _, err = f.service.SubscriptionOpenVPN(f.ctx, first.Token, 0, false); err != nil {
		t.Fatal("the resumed account did not serve the file")
	}
	off := mutationChange(t, f, account, mutationOperation(971), ChangeInput{Policy: users.PolicyChange{OpenVPNEnabled: users.Field[bool]{Present: true, Value: false}}}).Account
	kept, err := f.service.SubscriptionLink(f.ctx, f.token, off.ID, false)
	if err != nil || kept.Token != first.Token {
		t.Fatal("the account lost its link")
	}
	if _, err = f.service.SubscriptionOpenVPN(f.ctx, first.Token, 0, false); !errors.Is(err, ErrNotFound) {
		t.Fatal("the switch off still served the file")
	}
	offPage, err := f.service.SubscriptionPage(f.ctx, first.Token)
	if err != nil || offPage.Status != "active" || subscriptionPageHas(offPage, "openvpn") || !subscriptionPageHas(offPage, "wireguard") {
		t.Fatal("the page did not keep the other protocol")
	}
	f.counts(t, map[string]int{"user_subscription_links": 1})
	rotated, err := f.service.SubscriptionLink(f.ctx, f.token, off.ID, true)
	if err != nil || rotated.Token == first.Token || !subscriptionTokenText(rotated.Token) {
		t.Fatal("regenerate kept the old link")
	}
	if _, err = f.service.SubscriptionOpenVPN(f.ctx, rotated.Token, 0, false); !errors.Is(err, ErrNotFound) {
		t.Fatal("the switch off still served the file")
	}
	on := mutationChange(t, f, off, mutationOperation(972), ChangeInput{Policy: users.PolicyChange{OpenVPNEnabled: users.Field[bool]{Present: true, Value: true}}}).Account
	current, err := f.service.SubscriptionLink(f.ctx, f.token, on.ID, false)
	if err != nil || current.Token != rotated.Token {
		t.Fatal("the account lost its link")
	}
	if _, err = f.service.SubscriptionOpenVPN(f.ctx, first.Token, 1, true); !errors.Is(err, ErrNotFound) {
		t.Fatal("the old link still served the file")
	}
	replaced, err := f.service.SubscriptionOpenVPN(f.ctx, rotated.Token, 1, true)
	if err != nil || !subscriptionFileOK(replaced, account.Username) || strings.Contains(replaced.Content, replaced.Password) {
		t.Fatalf("the new link did not serve the sealed account: %v", err)
	}
	f.drain(t, wgServicePGNodeOne)
	deleted, err := f.service.Delete(f.ctx, f.token, mutationOperation(973), on.ID, on.Revision)
	if err != nil || !deleted.Account.Deleted || deleted.Account.Active {
		t.Fatal("delete did not finish the account")
	}
	f.complete(t, wgServicePGNodeOne)
	if err = f.service.EraseReady(f.ctx); err != nil {
		t.Fatal("erasure failed")
	}
	var awaiting bool
	if err = f.pool.QueryRow(f.ctx, `SELECT local_revoke_pending FROM user_accounts WHERE id=$1`, on.ID).Scan(&awaiting); err != nil || !awaiting {
		t.Fatal("erasure must wait for local revocation", err)
	}
	rows, err := f.service.ShopSessions(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range rows {
		if row.ID == on.ID && row.Pending && row.OpenVPN == on.ResourceID {
			found = true
		}
	}
	if !found {
		t.Fatal("deleted account not queued for local revocation")
	}
	if err = f.service.ConfirmLocalRevocations(f.ctx, []int64{on.ID}); err != nil {
		t.Fatal(err)
	}
	if err = f.service.EraseReady(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.SubscriptionOpenVPN(f.ctx, rotated.Token, 0, false); !errors.Is(err, ErrNotFound) {
		t.Fatal("the erased link still served the file")
	}
	f.counts(t, map[string]int{"user_subscription_links": 0, "openvpn_accounts": 0, "openvpn_authorities": 1, "openvpn_servers": 1})
}

func subscriptionTokenText(token string) bool {
	if len(token) != 64 {
		return false
	}
	var nonzero bool
	for i := 0; i < len(token); i++ {
		c := token[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
		if c != '0' {
			nonzero = true
		}
	}
	return nonzero
}

func subscriptionPageHas(page SubscriptionPage, protocol string) bool {
	for _, item := range page.Protocols {
		if item.Protocol == protocol && item.Downloadable {
			return true
		}
	}
	return false
}

func subscriptionFileOK(file OpenVPNSubscription, resource string) bool {
	return file.Username == resource && file.NodeID == 1 && file.Filename == resource+".ovpn" && len(file.Password) == 20 &&
		strings.Contains(file.Content, "remote vpn.example.test 41194\n") && strings.Contains(file.Content, "auth-user-pass\n") && !strings.Contains(file.Content, "auth-user-pass ") && !strings.Contains(file.Content, "auth.txt") &&
		!strings.Contains(file.Content, file.Password)
}
