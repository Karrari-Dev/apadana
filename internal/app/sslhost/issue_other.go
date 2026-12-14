//go:build !linux

package sslhost

import "errors"

func Run(Request) error {
	return errors.New("automatic certificate issuance is not supported on this host")
}
