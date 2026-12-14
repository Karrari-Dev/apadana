package nodeagent

import "testing"

func TestBatchDiscardsANewerGeneration(t *testing.T) {
	var batch batchState
	first := beatResult{Revision: 2, Cursor: 10, Accounts: []desiredAccount{{Username: "one"}}}
	if _, done := batch.add(first); done {
		t.Fatal("a partial page was applied")
	}
	next := beatResult{Revision: 3, Cursor: 4, Complete: true, Accounts: []desiredAccount{{Username: "two"}}}
	ready, done := batch.add(next)
	if !done || len(ready) != 1 || ready[0].Username != "two" {
		t.Fatal("the partial set was kept after a newer generation")
	}
}

func TestBatchKeepsAccountsWhenTheGenerationIsUnchanged(t *testing.T) {
	var batch batchState
	batch.items = []desiredAccount{{Username: "kept"}}
	if ready, done := batch.add(beatResult{Unchanged: true}); done || ready != nil || len(batch.items) != 0 {
		t.Fatal("an unchanged generation was treated as a wipe")
	}
	if ready, done := batch.add(beatResult{Accounts: nil, Complete: true}); done || ready != nil {
		t.Fatal("a null account list was applied")
	}
}

func TestMaterializeReusesHeldSecrets(t *testing.T) {
	held := map[string]desiredAccount{"ada": {Username: "ada", OpenVPNPassword: "secret-value", Open: true}}
	list := []desiredAccount{{Username: "ada", Unchanged: true}, {Username: "beau", Open: false}}
	ready, err := materialize(list, held)
	if err != nil || len(ready) != 2 || ready[0].OpenVPNPassword != "secret-value" || ready[0].Unchanged || ready[1].Username != "beau" {
		t.Fatal("held secret was not reused")
	}
	if _, err = materialize([]desiredAccount{{Username: "missing", Unchanged: true}}, held); err == nil {
		t.Fatal("a stub without a held secret was accepted")
	}
}
