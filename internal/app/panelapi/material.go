package panelapi

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"time"
)

func loadTLS(c Config) (*tls.Config, error) {
	if _, ok := originHost(c.Origin); !ok {
		return nil, ErrConfig
	}
	if strings.HasPrefix(c.Origin, "http://") {
		if c.TLSCertificateFile != "" || c.TLSPrivateKeyFile != "" {
			return nil, ErrConfig
		}
		return nil, nil
	}
	if !absolute(c.TLSCertificateFile, 4096) || !absolute(c.TLSPrivateKeyFile, 4096) || c.TLSCertificateFile == c.TLSPrivateKeyFile {
		return nil, ErrConfig
	}
	cert, err := privateFile(c.TLSCertificateFile, 64<<10)
	defer clear(cert)
	if err != nil {
		return nil, ErrConfig
	}
	key, err := privateFile(c.TLSPrivateKeyFile, 64<<10)
	defer clear(key)
	if err != nil {
		return nil, ErrConfig
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil || len(pair.Certificate) < 1 {
		return nil, ErrConfig
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	host, ok := originHost(c.Origin)
	if err != nil || !ok || leaf.VerifyHostname(host) != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, ErrConfig
	}
	pair.Leaf = leaf
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, NextProtos: []string{"http/1.1"}}, nil
}
