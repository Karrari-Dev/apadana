package wgnative

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type counterFixture struct {
	iface                Interface
	transfer, handshakes string
	calls                []string
	indexChecks          int
	runErrField          string
	runErr               error
	indexErrorAt         int
	wrongPublicAt        int
	publicQueries        int
	onRun                func(string)
	buffers              [][]byte
}

func counterDriver() (*counterFixture, Interface) {
	i, _, _ := fixture()
	f := &counterFixture{iface: i}
	return f, i
}

func (f *counterFixture) driver() *Driver {
	return &Driver{checkIndex: func(i Interface) error {
		f.indexChecks++
		if i != f.iface || f.indexErrorAt == f.indexChecks {
			return ErrIdentity
		}
		return nil
	}, run: func(_ context.Context, args []string, secret *[32]byte, guard MutationGuard) ([]byte, error) {
		if len(args) != 3 || args[0] != "show" || args[1] != f.iface.Name || secret != nil || guard != nil {
			return nil, ErrNative
		}
		field := args[2]
		f.calls = append(f.calls, field)
		if f.onRun != nil {
			f.onRun(field)
		}
		if field == f.runErrField {
			return nil, f.runErr
		}
		var raw []byte
		switch field {
		case "public-key":
			f.publicQueries++
			k := f.iface.PublicKey
			if f.publicQueries == f.wrongPublicAt {
				k = key(99)
			}
			raw = []byte(encoded(k) + "\n")
		case "transfer":
			raw = []byte(f.transfer)
		case "latest-handshakes":
			raw = []byte(f.handshakes)
		default:
			return nil, ErrNative
		}
		f.buffers = append(f.buffers, raw)
		return raw, nil
	}}
}

func TestReadCountersWholeInterfaceExactDirectionsAndSorted(t *testing.T) {
	f, i := counterDriver()
	f.transfer = encoded(key(9)) + "\t18446744073709551615\t0\n" + encoded(key(2)) + "\t10\t20\n"
	f.handshakes = encoded(key(2)) + "\t1700000000\n" + encoded(key(9)) + "\t0\n"
	got, err := f.driver().ReadCounters(context.Background(), i)
	want := []PeerCounters{{PublicKey: key(2), ReceiveBytes: 10, TransmitBytes: 20, LastHandshake: time.Unix(1700000000, 0).UTC()}, {PublicKey: key(9), ReceiveBytes: math.MaxUint64, TransmitBytes: 0}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("counter values, server RX/upload TX/download, epoch0 or order mismatch")
	}
	if !reflect.DeepEqual(f.calls, []string{"public-key", "transfer", "latest-handshakes", "public-key"}) || f.indexChecks != 2 {
		t.Fatal("queries repeated, identity missing, or unsafe field requested")
	}
	for _, raw := range f.buffers {
		if !bytes.Equal(raw, make([]byte, len(raw))) {
			t.Fatal("raw native buffer retained")
		}
	}
}

func TestReadCountersEmptyInterface(t *testing.T) {
	f, i := counterDriver()
	got, err := f.driver().ReadCounters(context.Background(), i)
	if err != nil || len(got) != 0 || len(f.calls) != 4 {
		t.Fatal("empty interface rejected or unsafe query count")
	}
}

func TestReadCountersConcurrentCallsHaveIndependentResults(t *testing.T) {
	i, p, _ := fixture()
	var publicQueries, transferQueries, handshakeQueries atomic.Int32
	d := &Driver{checkIndex: func(got Interface) error {
		if got != i {
			return ErrIdentity
		}
		return nil
	}, run: func(_ context.Context, args []string, secret *[32]byte, guard MutationGuard) ([]byte, error) {
		if len(args) != 3 || args[0] != "show" || args[1] != i.Name || secret != nil || guard != nil {
			return nil, ErrNative
		}
		switch args[2] {
		case "public-key":
			publicQueries.Add(1)
			return []byte(encoded(i.PublicKey) + "\n"), nil
		case "transfer":
			transferQueries.Add(1)
			return []byte(encoded(p.PublicKey) + "\t17\t29\n"), nil
		case "latest-handshakes":
			handshakeQueries.Add(1)
			return []byte(encoded(p.PublicKey) + "\t0\n"), nil
		default:
			return nil, ErrNative
		}
	}}
	var wg sync.WaitGroup
	problems := make(chan bool, 16)
	for n := 0; n < 16; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for call := 0; call < 8; call++ {
				got, err := d.ReadCounters(context.Background(), i)
				if err != nil || len(got) != 1 || got[0].ReceiveBytes != 17 || got[0].TransmitBytes != 29 {
					problems <- true
					return
				}
				got[0].ReceiveBytes = 999
			}
		}()
	}
	wg.Wait()
	close(problems)
	for range problems {
		t.Fatal("concurrent snapshot state was shared or invalid")
	}
	if publicQueries.Load() != 256 || transferQueries.Load() != 128 || handshakeQueries.Load() != 128 {
		t.Fatal("concurrent calls repeated or skipped fields")
	}
}

func TestReadCountersInputAndContextValidation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		change    func(*Interface)
		ctx       func() (context.Context, context.CancelFunc)
		nilDriver bool
		want      error
	}{
		{"nil_context", nil, func() (context.Context, context.CancelFunc) { return nil, func() {} }, false, ErrInvalid},
		{"nil_driver", nil, nil, true, ErrInvalid},
		{"name", func(i *Interface) { i.Name = "all" }, nil, false, ErrInvalid},
		{"index", func(i *Interface) { i.Index = 0 }, nil, false, ErrInvalid},
		{"public_key", func(i *Interface) { i.PublicKey = [32]byte{} }, nil, false, ErrInvalid},
		{"cancel", nil, func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx, cancel
		}, false, ErrCanceled},
		{"deadline", nil, func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		}, false, ErrTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, i := counterDriver()
			if tc.change != nil {
				tc.change(&i)
			}
			ctx, cancel := context.Background(), func() {}
			if tc.ctx != nil {
				ctx, cancel = tc.ctx()
			}
			defer cancel()
			d := f.driver()
			if tc.nilDriver {
				d = nil
			}
			got, err := d.ReadCounters(ctx, i)
			if got != nil || err != tc.want || len(f.calls) != 0 || f.indexChecks != 0 {
				t.Fatal("invalid request executed native work or returned partial result")
			}
		})
	}
	t.Run("missing_runner", func(t *testing.T) {
		_, i := counterDriver()
		if got, err := (&Driver{}).ReadCounters(context.Background(), i); got != nil || err != ErrInvalid {
			t.Fatal("incomplete driver accepted")
		}
	})
}

func TestReadCountersIdentityAndNativeFaultsFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name              string
		indexAt, publicAt int
		field             string
		err, want         error
	}{
		{"index_before", 1, 0, "", nil, ErrIdentity}, {"index_after", 2, 0, "", nil, ErrIdentity},
		{"key_before", 0, 1, "", nil, ErrIdentity}, {"key_after", 0, 2, "", nil, ErrIdentity},
		{"transfer_native", 0, 0, "transfer", ErrNative, ErrNative},
		{"handshake_timeout", 0, 0, "latest-handshakes", ErrTimeout, ErrTimeout},
		{"transfer_limit", 0, 0, "transfer", ErrOutputLimit, ErrOutputLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, i := counterDriver()
			f.indexErrorAt = tc.indexAt
			f.wrongPublicAt = tc.publicAt
			f.runErrField, f.runErr = tc.field, tc.err
			got, err := f.driver().ReadCounters(context.Background(), i)
			if got != nil || err != tc.want {
				t.Fatal("fault became a partial/success result")
			}
		})
	}
	for _, field := range []string{"transfer", "latest-handshakes", "public-key"} {
		t.Run("cancel_during_"+field, func(t *testing.T) {
			f, i := counterDriver()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f.onRun = func(s string) {
				if s == field {
					cancel()
				}
			}
			if got, err := f.driver().ReadCounters(ctx, i); got != nil || err != ErrCanceled {
				t.Fatal("cancelled snapshot returned")
			}
		})
	}
}

func TestTransferParserStrictFieldsAndIntegers(t *testing.T) {
	k := encoded(key(2))
	for name, raw := range map[string]string{
		"missing_lf": k + "\t1\t2", "blank": k + "\t1\t2\n\n", "no_tabs": k + " 1 2\n",
		"missing_rx": k + "\t\t2\n", "missing_tx": k + "\t1\t\n", "missing_column": k + "\t1\n",
		"extra_column": k + "\t1\t2\t3\n", "duplicate": k + "\t1\t2\n" + k + "\t1\t2\n",
		"bad_key": "not-a-key\t1\t2\n", "zero_key": encoded([32]byte{}) + "\t1\t2\n",
		"crlf": k + "\t1\t2\r\n", "control": k + "\t1\t2\x00\n",
		"overflow_rx": k + "\t18446744073709551616\t2\n", "overflow_tx": k + "\t1\t18446744073709551616\n",
		"negative": k + "\t-1\t2\n", "plus": k + "\t1\t+2\n", "zero_prefix": k + "\t01\t2\n",
		"whitespace": k + "\t1\t2 \n", "float": k + "\t1.0\t2\n", "hex": k + "\t0x1\t2\n",
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := parseTransfer([]byte(raw)); got != nil || err != ErrMalformed {
				t.Fatal("malformed transfer accepted")
			}
		})
	}
	if _, err := parseTransfer(bytes.Repeat([]byte{'x'}, maxOutput+1)); err != ErrOutputLimit {
		t.Fatal("transfer output cap ignored")
	}
}

func TestHandshakeParserStrictInventoryAndTimestamps(t *testing.T) {
	a, b, c := encoded(key(2)), encoded(key(3)), encoded(key(4))
	for name, raw := range map[string]string{
		"missing": a + "\t1\n", "extra": a + "\t1\n" + b + "\t1\n" + c + "\t1\n",
		"unknown": a + "\t1\n" + c + "\t1\n", "duplicate": a + "\t1\n" + a + "\t1\n",
		"missing_lf": a + "\t1\n" + b + "\t1", "extra_column": a + "\t1\tx\n" + b + "\t1\n",
		"invalid_key": "bad\t1\n" + b + "\t1\n", "zero_key": encoded([32]byte{}) + "\t1\n" + b + "\t1\n",
		"negative": a + "\t-1\n" + b + "\t1\n", "plus": a + "\t+1\n" + b + "\t1\n",
		"leading_zero": a + "\t01\n" + b + "\t1\n", "empty": a + "\t\n" + b + "\t1\n",
		"overflow":      a + "\t18446744073709551616\n" + b + "\t1\n",
		"year_overflow": a + "\t253402300800\n" + b + "\t1\n",
	} {
		t.Run(name, func(t *testing.T) {
			peers := map[[32]byte]PeerCounters{key(2): {PublicKey: key(2)}, key(3): {PublicKey: key(3)}}
			if err := addHandshakes([]byte(raw), peers); err != ErrMalformed {
				t.Fatal("inconsistent handshake snapshot accepted")
			}
		})
	}
	t.Run("year9999_and_epoch0", func(t *testing.T) {
		peers := map[[32]byte]PeerCounters{key(2): {PublicKey: key(2)}, key(3): {PublicKey: key(3)}}
		if err := addHandshakes([]byte(a+"\t253402300799\n"+b+"\t0\n"), peers); err != nil || peers[key(2)].LastHandshake.Format(time.RFC3339) != "9999-12-31T23:59:59Z" || !peers[key(3)].LastHandshake.IsZero() {
			t.Fatal("timestamp bounds or never-handshake mapping wrong")
		}
	})
	if err := addHandshakes(bytes.Repeat([]byte{'x'}, maxOutput+1), nil); err != ErrOutputLimit {
		t.Fatal("handshake output cap ignored")
	}
}

func TestReadCountersRejectsInventoryChurnAndPartialData(t *testing.T) {
	for _, tc := range []struct{ name, transfer, handshakes string }{
		{"removed", encoded(key(2)) + "\t1\t2\n", ""},
		{"added", "", encoded(key(2)) + "\t1\n"},
		{"replaced", encoded(key(2)) + "\t1\t2\n", encoded(key(3)) + "\t1\n"},
		{"malformed_transfer", "private-value-invalid\n", ""},
		{"malformed_handshake", encoded(key(2)) + "\t1\t2\n", "private-value-invalid\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, i := counterDriver()
			f.transfer, f.handshakes = tc.transfer, tc.handshakes
			got, err := f.driver().ReadCounters(context.Background(), i)
			if got != nil || err != ErrMalformed || strings.Contains(err.Error(), "private") {
				t.Fatal("partial inventory accepted or raw data exposed")
			}
		})
	}
}

func largeCounterFixture(n int) (string, string) {
	var transfer, handshakes strings.Builder
	for i := 1; i <= n; i++ {
		k := encoded(countedKey(i))
		fmt.Fprintf(&transfer, "%s\t%d\t%d\n", k, i, i*2)
		fmt.Fprintf(&handshakes, "%s\t0\n", k)
	}
	return transfer.String(), handshakes.String()
}

func TestNativeInventoryAndOutputBounds(t *testing.T) {
	if maxPeers != 65534 || maxOutput != 64<<20 || strings.Contains(ErrCapacity.Error(), "fixture") {
		t.Fatal("frozen production bound not applied")
	}
	for _, n := range []int{200, maxPeers, maxPeers + 1} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			f, i := counterDriver()
			f.transfer, f.handshakes = largeCounterFixture(n)
			got, err := f.driver().ReadCounters(context.Background(), i)
			if n > maxPeers {
				if got != nil || !errors.Is(err, ErrCapacity) {
					t.Fatal("peer cap ignored")
				}
				return
			}
			if err != nil || len(got) != n {
				t.Fatal("bounded whole-interface inventory rejected")
			}
			for j, p := range got {
				if p.PublicKey != countedKey(j+1) || p.ReceiveBytes != uint64(j+1) || p.TransmitBytes != uint64((j+1)*2) {
					t.Fatal("large snapshot values/order mismatch")
				}
			}
		})
	}
	t.Run("handshake_cap", func(t *testing.T) {
		_, raw := largeCounterFixture(maxPeers + 1)
		if err := addHandshakes([]byte(raw), nil); err != ErrCapacity {
			t.Fatal("handshake record cap ignored")
		}
	})
	t.Run("short_lines_bounded", func(t *testing.T) {
		if _, err := splitLines(bytes.Repeat([]byte("x\n"), maxPeers+1)); err != ErrCapacity {
			t.Fatal("record index grew beyond cap")
		}
	})
	t.Run("peers_cap", func(t *testing.T) {
		var out strings.Builder
		for n := 1; n <= maxPeers+1; n++ {
			out.WriteString(encoded(countedKey(n)))
			out.WriteByte('\n')
		}
		if _, err := parsePeers([]byte(out.String())); err != ErrCapacity {
			t.Fatal("shared peer parser cap ignored")
		}
	})
}

func TestMalformedFieldSplittingHasBoundedAllocation(t *testing.T) {

	tabs := bytes.Repeat([]byte{'\t'}, maxOutput-1)
	tabs = append(tabs, '\n')
	spaces := []byte(encoded(key(2)) + "\t" + strings.Repeat(" ", maxOutput-47) + "\n")
	for _, tc := range []struct {
		name  string
		parse func() error
	}{
		{"transfer_columns", func() error { _, err := parseTransfer(tabs); return err }},
		{"handshake_columns", func() error { return addHandshakes(tabs, map[[32]byte]PeerCounters{key(2): {PublicKey: key(2)}}) }},
		{"shared_keyed_columns", func() error { _, err := keyedLines(tabs, map[[32]byte]struct{}{key(2): {}}); return err }},
		{"allowed_prefixes", func() error { _, err := parseAllowed(spaces, map[[32]byte]struct{}{key(2): {}}); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			err := tc.parse()
			runtime.ReadMemStats(&after)
			if err != ErrMalformed {
				t.Fatal("malformed bounded input accepted")
			}
			if after.TotalAlloc-before.TotalAlloc > 8<<20 {
				t.Fatal("malformed output allocated unbounded field descriptors")
			}
		})
	}
}
