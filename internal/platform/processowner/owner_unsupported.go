//go:build !linux

package processowner

func Acquire(string) (*Owner, error) { return nil, ErrOwner }
