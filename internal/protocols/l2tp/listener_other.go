//go:build !linux

package l2tp

func Ready(string) bool { return false }

func PrepareProduct(string) error { return ErrDaemon }

func AlignProduct(string) error { return ErrDaemon }

func ApplyLogins(string, []Login) error { return ErrDaemon }

type Running struct{}

func Start(string) (*Running, error) { return nil, ErrDaemon }

func (*Running) Stop() {}
