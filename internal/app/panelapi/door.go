package panelapi

import (
	"net/http"
	"sync"
)

type panelDoor struct {
	mu  sync.Mutex
	srv *http.Server
}

func (d *panelDoor) use(srv *http.Server) {
	d.mu.Lock()
	d.srv = srv
	d.mu.Unlock()
}

func (d *panelDoor) current(srv *http.Server) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.srv == srv
}

func (d *panelDoor) replace(next *http.Server) *http.Server {
	d.mu.Lock()
	old := d.srv
	d.srv = next
	d.mu.Unlock()
	return old
}
