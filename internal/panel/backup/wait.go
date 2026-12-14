package backup

import (
	"context"
	"os"
	"strings"
	"time"
)

func WaitStatus(ctx context.Context, path string) error {
	return waitFor(ctx, path, "")
}

func WaitNext(ctx context.Context, path, skip string) error {
	return waitFor(ctx, path, skip)
}

func waitFor(ctx context.Context, path, skip string) error {
	timer := time.NewTimer(10 * time.Minute)
	defer timer.Stop()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		token, err := readStatus(path)
		if err == nil && token != skip {
			switch token {
			case "ok":
				return nil
			case "invalid":
				return ErrArchive
			case "ssl":
				return ErrSSL
			default:
				return ErrFailed
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return ErrFailed
		case <-tick.C:
		}
	}
}

func readStatus(path string) (string, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)), nil
}
