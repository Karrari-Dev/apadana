package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
)

var (
	ErrInvalid = errors.New("invalid administrator password input")
	ErrBusy    = errors.New("administrator password budget busy")
	ErrRecord  = errors.New("invalid administrator password record")
)

const phcPrefix = "$argon2id$v=19$m=65536,t=3,p=4$"

var admission = make(chan struct{}, 1)

func contextError(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	return ctx.Err()
}

func validInput(ctx context.Context, input []byte) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	if len(input) == 0 || len(input) > 1024 {
		return ErrInvalid
	}
	return nil
}

func withAdmission(ctx context.Context, work func() error) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	select {
	case admission <- struct{}{}:
		defer func() { <-admission }()
	default:
		if err := contextError(ctx); err != nil {
			return err
		}
		return ErrBusy
	}
	if err := contextError(ctx); err != nil {
		return err
	}
	err := work()
	if contextErr := contextError(ctx); contextErr != nil {
		return contextErr
	}
	return err
}

func Hash(ctx context.Context, input []byte) (string, error) {
	return hashWithEntropy(ctx, input, rand.Reader)
}

func hashWithEntropy(ctx context.Context, input []byte, entropy io.Reader) (string, error) {
	if err := validInput(ctx, input); err != nil {
		return "", err
	}
	var salt [16]byte
	defer clear(salt[:])
	var derived []byte
	defer func() { clear(derived) }()
	err := withAdmission(ctx, func() error {
		private := append([]byte(nil), input...)
		defer clear(private)
		if _, err := io.ReadFull(entropy, salt[:]); err != nil {
			return ErrInvalid
		}
		if err := contextError(ctx); err != nil {
			return err
		}
		derived = argon2.IDKey(private, salt[:], 3, 65536, 4, 32)
		return nil
	})
	if err != nil {
		return "", err
	}
	record := phcPrefix + base64.RawStdEncoding.EncodeToString(salt[:]) + "$" + base64.RawStdEncoding.EncodeToString(derived)
	if err := contextError(ctx); err != nil {
		return "", err
	}
	return record, nil
}

func parseRecord(record string) (salt [16]byte, digest [32]byte, err error) {
	defer func() {
		if err != nil {
			clear(salt[:])
			clear(digest[:])
		}
	}()
	if len(record) > 128 || !strings.HasPrefix(record, phcPrefix) {
		err = ErrRecord
		return
	}
	saltText, digestText, ok := strings.Cut(record[len(phcPrefix):], "$")
	if !ok || len(saltText) != 22 || len(digestText) != 43 {
		err = ErrRecord
		return
	}
	strict := base64.RawStdEncoding.Strict()
	if n, decodeErr := strict.Decode(salt[:], []byte(saltText)); decodeErr != nil || n != len(salt) {
		err = ErrRecord
		return
	}
	if n, decodeErr := strict.Decode(digest[:], []byte(digestText)); decodeErr != nil || n != len(digest) {
		err = ErrRecord
		return
	}

	if base64.RawStdEncoding.EncodeToString(salt[:]) != saltText || base64.RawStdEncoding.EncodeToString(digest[:]) != digestText {
		err = ErrRecord
	}
	return
}

func Verify(ctx context.Context, input []byte, record string) (bool, error) {
	if err := validInput(ctx, input); err != nil {
		return false, err
	}
	salt, digest, err := parseRecord(record)
	defer clear(salt[:])
	defer clear(digest[:])
	if err != nil {
		return false, err
	}
	var derived []byte
	defer func() { clear(derived) }()
	err = withAdmission(ctx, func() error {
		private := append([]byte(nil), input...)
		defer clear(private)
		derived = argon2.IDKey(private, salt[:], 3, 65536, 4, 32)
		return nil
	})
	if err != nil {
		return false, err
	}
	match := subtle.ConstantTimeCompare(derived, digest[:]) == 1
	if err := contextError(ctx); err != nil {
		return false, err
	}
	return match, nil
}
