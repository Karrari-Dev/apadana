//go:build !linux

package secretbox

func Load(string) (*Box, error) { return nil, ErrKeyring }

func LoadActive(string) (*Box, [32]byte, error) { return nil, [32]byte{}, ErrKeyring }
