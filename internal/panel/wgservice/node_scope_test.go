package wgservice

import (
	"testing"
	"time"
)

func TestNodeScopeSendsAUserAgainWhenTheirSessionsElsewhereChange(t *testing.T) {
	scope := &nodeScope{seen: map[int64]time.Time{}, revision: map[int64]sentAccount{}}
	now := time.Now()
	if !scope.wanted(7, 3, 1, now) {
		t.Fatal("a user never sent was not wanted")
	}
	scope.sent(map[int64]sentAccount{7: {revision: 3, elsewhere: 1}}, true, now)
	if scope.wanted(7, 3, 1, now.Add(2*time.Second)) {
		t.Fatal("an unchanged offline user was wanted again")
	}
	if !scope.wanted(7, 3, 0, now.Add(2*time.Second)) {
		t.Fatal("a session that ended elsewhere waited for the full sweep")
	}
	scope.sent(map[int64]sentAccount{7: {revision: 3, elsewhere: 0}}, false, now.Add(2*time.Second))
	if scope.wanted(7, 3, 0, now.Add(4*time.Second)) {
		t.Fatal("the dropped count was sent twice")
	}
	if !scope.wanted(7, 3, 2, now.Add(4*time.Second)) {
		t.Fatal("a new session elsewhere waited for the full sweep")
	}
	if !scope.wanted(7, 4, 0, now.Add(4*time.Second)) {
		t.Fatal("a revision change was not wanted")
	}
}
