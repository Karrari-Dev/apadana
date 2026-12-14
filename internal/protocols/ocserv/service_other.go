//go:build !linux

package ocserv

func WriteService(string, string, []byte, Settings) error { return ErrDaemon }

func PrepareProduct(string) error { return ErrDaemon }

func ApplyLogins(string, []Login) error { return ErrDaemon }

func Start(string, int) (*Running, error) { return nil, ErrDaemon }

type Running struct{}

func (*Running) Stop() {}
