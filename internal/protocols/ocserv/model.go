package ocserv

import (
	"errors"
	"fmt"
	"io"
)

const (
	passwordKind     = "ocserv.password.v1"
	passwordLength   = 20
	passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	typedPasswordMax = 256
	sealVersion      = 1
	redacted         = "ocserv.Account[REDACTED]"
)

var ErrInvalid = errors.New("invalid ocserv account")

var ErrDaemon = errors.New("ocserv daemon did not start")

func (Sealed) String() string                 { return redacted }
func (Sealed) GoString() string               { return redacted }
func (Sealed) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }
