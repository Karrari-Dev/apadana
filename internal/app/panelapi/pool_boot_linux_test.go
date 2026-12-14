//go:build linux

package panelapi

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type bootPostgres struct {
	dir      string
	accepted atomic.Int32
	stall    int32
}

func startBootPostgres(t *testing.T, stall int32) *bootPostgres {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "pgboot")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, ".s.PGSQL.5432"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	p := &bootPostgres{dir: dir, stall: stall}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			n := p.accepted.Add(1)
			go p.serve(conn, n <= p.stall)
		}
	}()
	return p
}

func pgMessage(kind byte, body []byte) []byte {
	out := []byte{kind, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(out[1:], uint32(len(body)+4))
	return append(out, body...)
}

func (p *bootPostgres) serve(conn net.Conn, stall bool) {
	defer conn.Close()
	var size [4]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return
	}
	if _, err := io.CopyN(io.Discard, conn, int64(binary.BigEndian.Uint32(size[:]))-4); err != nil {
		return
	}
	if stall {
		time.Sleep(3500 * time.Millisecond)
		_, _ = conn.Write(pgMessage('R', []byte{0, 0, 0, 0}))
		return
	}
	ready := pgMessage('Z', []byte{'I'})
	if _, err := conn.Write(append(pgMessage('R', []byte{0, 0, 0, 0}), ready...)); err != nil {
		return
	}
	for {
		var head [5]byte
		if _, err := io.ReadFull(conn, head[:]); err != nil {
			return
		}
		body := make([]byte, int(binary.BigEndian.Uint32(head[1:]))-4)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		switch head[0] {
		case 'Q':
			if !strings.Contains(string(body), "transaction_read_only") {
				_, _ = conn.Write(append(pgMessage('I', nil), ready...))
				continue
			}
			field := append([]byte("transaction_read_only\x00"), 0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 255, 255, 255, 255, 255, 255, 0, 0)
			reply := pgMessage('T', append([]byte{0, 1}, field...))
			reply = append(reply, pgMessage('D', []byte{0, 1, 0, 0, 0, 3, 'o', 'f', 'f'})...)
			reply = append(reply, pgMessage('C', []byte("SHOW\x00"))...)
			_, _ = conn.Write(append(reply, ready...))
		case 'S':
			fail := pgMessage('E', []byte("SERROR\x00C42501\x00Mboot fixture refuses queries\x00\x00"))
			_, _ = conn.Write(append(fail, ready...))
		case 'X':
			return
		}
	}
}

func bootPool(t *testing.T, stall int32) (*bootPostgres, error) {
	t.Helper()
	p := startBootPostgres(t, stall)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := openPool(ctx, PGConfig{SocketDirectory: p.dir, Database: "apadana", User: "apadana", MaxConns: 4})
	if pool != nil {
		pool.Close()
	}
	return p, err
}

func TestPanelStartupSurvivesASlowFirstDatabaseBackend(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	p, err := bootPool(t, 1)
	if !strings.Contains(logged.String(), "panel api startup: database not ready (attempt 1), retrying") || strings.Contains(logged.String(), p.dir) {
		t.Fatalf("the retry was not logged, or the log named the socket: %q", logged.String())
	}
	if !errors.Is(err, ErrStorage) || !strings.Contains(err.Error(), "database identity") {
		t.Fatalf("a first backend slower than the connect timeout stopped startup before the database answered: %v", err)
	}
	if p.accepted.Load() < 2 {
		t.Fatal("startup never tried the database again")
	}
}

func TestPanelStartupWithAPromptDatabaseControl(t *testing.T) {
	start := time.Now()
	p, err := bootPool(t, 0)
	if !errors.Is(err, ErrStorage) || time.Since(start) > 2*time.Second {
		t.Fatalf("control: a prompt database that refuses queries was not refused at once: %v", err)
	}
	if p.accepted.Load() != 1 {
		t.Fatalf("control: a prompt database was dialled %d times", p.accepted.Load())
	}
}
