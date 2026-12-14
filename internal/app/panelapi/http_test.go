package panelapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPanelHTTPBudgetStopAndFailFast(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	b := &httpBudget{slots: make(chan struct{}, 1), next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-release; w.WriteHeader(204) })}
	done := make(chan struct{})
	go func() { defer close(done); b.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil)) }()
	<-entered
	w := httptest.NewRecorder()
	b.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 503 {
		t.Fatal("full request budget queued new work")
	}
	b.stop()
	close(release)
	<-done
	b.joined.Wait()
	w = httptest.NewRecorder()
	b.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 503 {
		t.Fatal("stopped budget admitted a handler")
	}
}

func TestPanelCancelledWait(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if wait(ctx, time.Hour) {
		t.Fatal("cancelled bounded loop waited")
	}
}

func TestPanelPGConfigIgnoresAmbientRoutingAndPasswords(t *testing.T) {
	t.Setenv("PGHOST", "foreign.invalid")
	t.Setenv("PGPORT", "6543")
	t.Setenv("PGDATABASE", "foreign")
	t.Setenv("PGUSER", "foreign")
	t.Setenv("PGPASSWORD", "synthetic-unused")
	t.Setenv("PGSERVICE", "must-not-read")
	t.Setenv("PGSERVICEFILE", "/file-must-not-be-read")
	t.Setenv("PGPASSFILE", "/file-must-not-be-read")
	t.Setenv("PGOPTIONS", "-csearch_path=foreign")
	t.Setenv("PGCONNECT_TIMEOUT", "invalid-unused")
	t.Setenv("PGTARGETSESSIONATTRS", "invalid-unused")
	t.Setenv("PGCHANNELBINDING", "invalid-unused")
	t.Setenv("PGREQUIREAUTH", "invalid-unused")
	t.Setenv("PGMINPROTOCOLVERSION", "invalid-unused")
	t.Setenv("PGMAXPROTOCOLVERSION", "invalid-unused")
	cfg, err := poolConfig(PGConfig{SocketDirectory: "/run/postgresql", Database: "apadana_go_test", User: "apadana_test", MaxConns: 8})
	if platformAllowed() == ErrUnsupported {
		if err != ErrUnsupported {
			t.Fatal("non-Linux PG configuration did not fail closed")
		}
		return
	}
	if err != nil || cfg.ConnConfig.Host != "/run/postgresql" || cfg.ConnConfig.Port != 5432 || cfg.ConnConfig.Database != "apadana_go_test" || cfg.ConnConfig.User != "apadana_test" || cfg.ConnConfig.Password != "" || cfg.ConnConfig.TLSConfig != nil || len(cfg.ConnConfig.Fallbacks) != 0 || cfg.ConnConfig.RuntimeParams["search_path"] != "public" || cfg.ConnConfig.RuntimeParams["timezone"] != "UTC" || cfg.ConnConfig.RequireAuth != "none" || cfg.MaxConns != 8 || cfg.ConnConfig.StatementCacheCapacity != 64 {
		t.Fatal("ambient PG routing/password overrode trusted fixed peer configuration")
	}
}
