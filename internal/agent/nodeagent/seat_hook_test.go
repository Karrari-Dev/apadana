package nodeagent

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSeatHookRefusesOnlyOnARealAnswer(t *testing.T) {
	for _, c := range []struct {
		status int
		allow  bool
		want   string
	}{{200, true, ""}, {409, false, "connection limit reached"}, {404, false, "does not know"}, {500, false, "HTTP 500"}} {
		v := judgeSeat(c.status, nil, time.Second)
		if v.Allow != c.allow || !strings.Contains(v.Reason, c.want) {
			t.Fatal(c.status, v)
		}
	}
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(time.Second) }))
	defer slow.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, slow.URL, nil)
	_, err := http.DefaultClient.Do(req)
	if v := judgeSeat(0, err, 5*time.Second); !v.Allow || !strings.Contains(v.Reason, "did not answer within 5s (timeout)") {
		t.Fatal("slow panel", err, v)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := listener.Addr().String()
	listener.Close()
	_, err = http.Post("http://"+closed+"/", "application/json", nil)
	if v := judgeSeat(0, err, 5*time.Second); !v.Allow || !strings.Contains(v.Reason, "connection refused") {
		t.Fatal("panel down", err, v)
	}
	if v := judgeSeat(0, &url.Error{Op: "Post", URL: "https://p", Err: errPanel}, 5*time.Second); v.Allow {
		t.Fatal("a panel failing its pinned certificate was trusted", v)
	}
	if v := judgeSeat(0, errSeatSetup, 5*time.Second); v.Allow {
		t.Fatal("unconfigured node allowed", v)
	}
}
