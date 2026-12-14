//go:build !linux

package install

import "context"

func Inspect(context.Context, Request) (Plan, error) { return Plan{}, ErrUnsupported }
