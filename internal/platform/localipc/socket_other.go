//go:build !linux

package localipc

import (
	"context"
	"fmt"
	"io"
)

type Listener struct{}

func (Listener) String() string                                    { return "localipc.Listener[redacted]" }
func (l Listener) GoString() string                                { return l.String() }
func (l Listener) Format(s fmt.State, _ rune)                      { _, _ = io.WriteString(s, l.String()) }
func Listen(path string, apiUID, apiGID uint32) (*Listener, error) { return nil, ErrUnsupported }
func Dial(ctx context.Context, path string) (*Channel, error) {
	if ctx == nil {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, ErrUnsupported
}
func (l *Listener) Accept(ctx context.Context) (*Channel, error) {
	if ctx == nil {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, ErrUnsupported
}
func (l *Listener) Close() error { return nil }
