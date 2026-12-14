package password

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func syntheticRecord() string {
	return "$argon2id$v=19$m=65536,t=3,p=4$" + base64.RawStdEncoding.EncodeToString(make([]byte, 16)) + "$" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
}

func TestPasswordRealProfileRoundTripWrongAndFreshSalt(t *testing.T) {
	input := []byte("synthetic admin credential 7")
	defer clear(input)
	before := bytes.Clone(input)
	defer clear(before)
	first, err := Hash(context.Background(), input)
	if err != nil || !strings.HasPrefix(first, "$argon2id$v=19$m=65536,t=3,p=4$") || len(first) > 128 {
		t.Fatal("real profile hash failed or wrong profile was used")
	}
	if valid, err := Verify(context.Background(), input, first); err != nil || !valid {
		t.Fatal("real Argon2id roundtrip failed")
	}
	if valid, err := Verify(context.Background(), []byte("different synthetic credential 7"), first); err != nil || valid {
		t.Fatal("wrong credential accepted or returned a non-mismatch error")
	}
	second, err := Hash(context.Background(), input)
	if err != nil || second == first {
		t.Fatal("fresh random salt was not used")
	}
	firstSalt, firstDigest, err := parseRecord(first)
	defer clear(firstSalt[:])
	defer clear(firstDigest[:])
	secondSalt, secondDigest, secondErr := parseRecord(second)
	defer clear(secondSalt[:])
	defer clear(secondDigest[:])
	if err != nil || secondErr != nil || firstSalt == secondSalt {
		t.Fatal("generated PHC salt is invalid or repeated")
	}
	if !bytes.Equal(input, before) {
		t.Fatal("caller-owned password was mutated")
	}
}

func TestPasswordByteBoundariesAndNoNormalization(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
	}{{"minimum", 1}, {"maximum", 1024}} {
		t.Run(tc.name, func(t *testing.T) {
			input := bytes.Repeat([]byte{0}, tc.size)
			input[0] = ' '
			if tc.size > 1 {
				copy(input[1:], []byte("\t\xff\x00\r\n synthetic bytes "))
			}
			defer clear(input)
			before := bytes.Clone(input)
			defer clear(before)
			record, err := Hash(context.Background(), input)
			if err != nil {
				t.Fatal("valid primitive byte boundary rejected")
			}
			if valid, err := Verify(context.Background(), input, record); err != nil || !valid {
				t.Fatal("byte boundary roundtrip failed")
			}
			changed := bytes.Clone(input)
			defer clear(changed)
			changed[0] = '\t'
			if valid, err := Verify(context.Background(), changed, record); err != nil || valid {
				t.Fatal("password bytes were normalized or truncated")
			}
			if !bytes.Equal(input, before) {
				t.Fatal("caller bytes changed")
			}
		})
	}
}

func TestPasswordRejectsInvalidInputsBeforeAdmission(t *testing.T) {
	for _, input := range [][]byte{nil, {}, make([]byte, 1025)} {
		if record, err := Hash(context.Background(), input); !errors.Is(err, ErrInvalid) || record != "" {
			t.Fatal("invalid password produced record")
		}
		if valid, err := Verify(context.Background(), input, syntheticRecord()); !errors.Is(err, ErrInvalid) || valid {
			t.Fatal("invalid password accepted")
		}
	}
	if record, err := Hash(nil, []byte("synthetic")); !errors.Is(err, ErrInvalid) || record != "" {
		t.Fatal("nil context accepted")
	}
	if valid, err := Verify(nil, []byte("synthetic"), syntheticRecord()); !errors.Is(err, ErrInvalid) || valid {
		t.Fatal("nil verify context accepted")
	}
	for _, deadline := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		want := context.Canceled
		if deadline {
			cancel()
			ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			want = context.DeadlineExceeded
		} else {
			cancel()
		}
		if record, err := Hash(ctx, []byte("synthetic")); !errors.Is(err, want) || record != "" {
			t.Fatal("context failure not preserved")
		}
		if valid, err := Verify(ctx, []byte("synthetic"), syntheticRecord()); !errors.Is(err, want) || valid {
			t.Fatal("verify context failure not preserved")
		}
		cancel()
	}
}

func TestPasswordStrictRecordRejectsBeforeKDFOrAdmission(t *testing.T) {
	valid := syntheticRecord()
	parts := strings.Split(valid, "$")
	badSalt := parts[4][:21] + "B"
	badDigest := parts[5][:42] + "B"
	for name, record := range map[string]string{
		"empty": "", "oversized": strings.Repeat("x", 129), "wrong-algorithm": strings.Replace(valid, "argon2id", "argon2i", 1),
		"old-version": strings.Replace(valid, "v=19", "v=16", 1), "high-memory": strings.Replace(valid, "m=65536", "m=4294967295", 1),
		"low-memory": strings.Replace(valid, "m=65536", "m=8", 1), "time": strings.Replace(valid, "t=3", "t=1", 1),
		"parallelism": strings.Replace(valid, "p=4", "p=1", 1), "param-order": strings.Replace(valid, "m=65536,t=3,p=4", "t=3,m=65536,p=4", 1),
		"duplicate-param": strings.Replace(valid, "p=4", "p=4,p=4", 1), "extra-part": valid + "$extra", "leading-space": " " + valid,
		"trailing-newline": valid + "\n", "salt-padding": strings.Replace(valid, parts[4], parts[4]+"==", 1),
		"digest-padding": valid + "=", "short-salt": strings.Replace(valid, parts[4], parts[4][:21], 1),
		"short-digest": valid[:len(valid)-1], "salt-trailing-bits": strings.Replace(valid, parts[4], badSalt, 1),
		"digest-trailing-bits": strings.Join(parts[:5], "$") + "$" + badDigest,
		"salt-character":       strings.Replace(valid, parts[4], "!"+parts[4][1:], 1), "digest-character": valid[:len(valid)-1] + "!",
		"salt-newline": strings.Replace(valid, parts[4], "\n"+parts[4][1:], 1), "digest-newline": valid[:len(valid)-1] + "\n",
	} {
		t.Run(name, func(t *testing.T) {

			admission <- struct{}{}
			defer func() { <-admission }()
			if accepted, err := Verify(context.Background(), []byte("synthetic"), record); !errors.Is(err, ErrRecord) || accepted {
				t.Fatal("malformed record reached admission/KDF or was accepted")
			}
		})
	}
}

func awaitPasswordWork(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("password admission did not finish within bounded test deadline")
		return nil
	}
}

func TestPasswordSharedAdmissionBusyAndNoWaiter(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- withAdmission(context.Background(), func() error { close(started); <-finish; return nil })
	}()
	<-started
	defer func() { close(finish); awaitPasswordWork(t, done) }()
	input := []byte("synthetic busy credential")
	defer clear(input)
	before := bytes.Clone(input)
	defer clear(before)
	result := make(chan error, 1)
	go func() { _, err := Hash(context.Background(), input); result <- err }()
	if !errors.Is(awaitPasswordWork(t, result), ErrBusy) {
		t.Fatal("Hash did not share occupied budget")
	}
	go func() { _, err := Verify(context.Background(), input, syntheticRecord()); result <- err }()
	if !errors.Is(awaitPasswordWork(t, result), ErrBusy) || len(admission) != 1 || !bytes.Equal(input, before) {
		t.Fatal("Verify waited, changed input or bypassed shared budget")
	}
}

func TestPasswordCanceledWorkRetainsSlotUntilActuallyDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, finish := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-finish:
		default:
			close(finish)
		}
	}()
	done := make(chan error, 1)
	go func() { done <- withAdmission(ctx, func() error { close(started); <-finish; return nil }) }()
	<-started
	cancel()
	select {
	case <-done:
		t.Fatal("cancellation detached active work")
	default:
	}
	if len(admission) != 1 {
		t.Fatal("canceled active work released its slot early")
	}
	if _, err := Hash(context.Background(), []byte("synthetic")); !errors.Is(err, ErrBusy) {
		t.Fatal("new KDF entered while canceled work still ran")
	}
	close(finish)
	if !errors.Is(awaitPasswordWork(t, done), context.Canceled) || len(admission) != 0 {
		t.Fatal("completion did not preserve cancellation and release slot")
	}
	called := false
	if err := withAdmission(context.Background(), func() error { called = true; return nil }); err != nil || !called {
		t.Fatal("slot did not become available after actual completion")
	}
}

type failingEntropy struct{}

func (failingEntropy) Read([]byte) (int, error) {
	return 0, errors.New("synthetic sensitive reader failure")
}

func TestPasswordEntropyFailureSanitizedAndInputPreserved(t *testing.T) {
	input := []byte("synthetic entropy credential")
	defer clear(input)
	before := bytes.Clone(input)
	defer clear(before)
	for _, entropy := range []io.Reader{failingEntropy{}, bytes.NewReader(make([]byte, 15))} {
		record, err := hashWithEntropy(context.Background(), input, entropy)
		if !errors.Is(err, ErrInvalid) || record != "" || !bytes.Equal(input, before) || strings.Contains(err.Error(), "sensitive") || len(admission) != 0 {
			t.Fatal("entropy failure leaked details/material, mutated caller input or retained admission")
		}
	}
}

type blockedEntropy struct{ started, finish chan struct{} }

func (r blockedEntropy) Read(dst []byte) (int, error) {
	close(r.started)
	<-r.finish
	for i := range dst {
		dst[i] = byte(i + 1)
	}
	return len(dst), nil
}

func TestPasswordCanceledHashReturnsNoOutputAndPreservesInput(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	input := []byte("synthetic canceled hash credential")
	defer clear(input)
	before := bytes.Clone(input)
	defer clear(before)
	started, finish := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-finish:
		default:
			close(finish)
		}
	}()
	type result struct {
		record string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		record, err := hashWithEntropy(ctx, input, blockedEntropy{started, finish})
		done <- result{record, err}
	}()
	<-started
	cancel()
	if _, err := Hash(context.Background(), []byte("synthetic busy")); !errors.Is(err, ErrBusy) {
		t.Fatal("canceled Hash released admission while work was blocked")
	}
	close(finish)
	select {
	case got := <-done:
		if !errors.Is(got.err, context.Canceled) || got.record != "" || !bytes.Equal(input, before) || len(admission) != 0 {
			t.Fatal("canceled Hash returned output or changed caller bytes")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled Hash did not finish after its work ended")
	}
}

func TestPasswordErrorsDoNotEchoSensitiveInputs(t *testing.T) {
	input := bytes.Repeat([]byte("synthetic-sensitive-marker"), 100)
	defer clear(input)
	if record, err := Hash(context.Background(), input); err != ErrInvalid || record != "" {
		t.Fatal("invalid input error was not a fixed sentinel")
	}
	if valid, err := Verify(context.Background(), []byte("synthetic"), "synthetic-sensitive-record"); err != ErrRecord || valid {
		t.Fatal("record error was not a fixed sentinel")
	}
}
