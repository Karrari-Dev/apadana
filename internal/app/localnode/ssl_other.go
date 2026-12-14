//go:build !linux

package localnode

import "errors"

func startCertificate(string) error {
	return errors.New("automatic certificate issuance is not supported on this host")
}
