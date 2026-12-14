package nodeagent

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var readTimeout = 15 * time.Second

var errReadTimeout = errors.New("tool read timed out")

var ciscoWrites atomic.Int64

type toolOut struct {
	body []byte
	err  error
	gen  int64
}

type toolReads struct {
	mu  sync.Mutex
	out map[string]toolOut
}

func newToolReads() *toolReads {
	return &toolReads{out: map[string]toolOut{}}
}

func runRead(ctx context.Context, name string, args ...string) ([]byte, error) {
	return boundedRead(ctx, false, name, args...)
}

func runReadCombined(ctx context.Context, name string, args ...string) ([]byte, error) {
	return boundedRead(ctx, true, name, args...)
}

func boundedRead(ctx context.Context, combined bool, name string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	bounded, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	cmd := exec.CommandContext(bounded, name, args...)
	cmd.WaitDelay = time.Second
	var out []byte
	var err error
	if combined {
		out, err = cmd.CombinedOutput()
	} else {
		out, err = cmd.Output()
	}
	if err != nil && ctx.Err() == nil && errors.Is(bounded.Err(), context.DeadlineExceeded) {
		return nil, errReadTimeout
	}
	return out, err
}

func (r *toolReads) output(ctx context.Context, name string, args ...string) ([]byte, error) {
	if r == nil {
		return runRead(ctx, name, args...)
	}
	if name == "wg" && len(args) == 3 && args[0] == "show" && (args[2] == "transfer" || args[2] == "allowed-ips") {
		dump, err := r.output(ctx, "wg", "show", args[1], "dump")
		if err != nil {
			return dump, err
		}
		return wireFromDump(dump, args[2]), nil
	}
	gen := int64(0)
	if name == "occtl" {
		gen = ciscoWrites.Load()
	}
	key := name + "\x00" + strings.Join(args, "\x00")
	r.mu.Lock()
	hit, ok := r.out[key]
	r.mu.Unlock()
	if ok && hit.gen == gen {
		return hit.body, hit.err
	}
	body, err := runRead(ctx, name, args...)
	r.mu.Lock()
	r.out[key] = toolOut{body: body, err: err, gen: gen}
	r.mu.Unlock()
	return body, err
}

func wireFromDump(dump []byte, view string) []byte {
	var out strings.Builder
	for _, line := range strings.Split(string(dump), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != 8 {
			continue
		}
		out.WriteString(fields[0])
		out.WriteByte('\t')
		if view == "transfer" {
			out.WriteString(fields[5])
			out.WriteByte('\t')
			out.WriteString(fields[6])
		} else {
			out.WriteString(strings.ReplaceAll(fields[3], ",", " "))
		}
		out.WriteByte('\n')
	}
	return []byte(out.String())
}
