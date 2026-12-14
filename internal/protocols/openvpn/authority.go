package openvpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"apadana.local/apadana/internal/domain/command"
)

const (
	authorityKind = "openvpn.ca.v1"
	serverKind    = "openvpn.server-certificate.v1"
)

type AuthorityMaterial struct {
	KeyID, NodeID, AuthorityID string
	Generation, Revision       int64
	Version                    int64
	Now                        time.Time
}

type ServerMaterial struct {
	KeyID, NodeID, AuthorityID, ServerID string
	Generation, Revision                 int64
	Version                              int64
	Now                                  time.Time
}

type Authority struct {
	CA  *x509.Certificate
	Key *ecdsa.PrivateKey
}

func (Authority) String() string                 { return redacted }
func (Authority) GoString() string               { return redacted }
func (Authority) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }

type Leaf struct {
	CA   *x509.Certificate
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

func (Leaf) String() string                 { return redacted }
func (Leaf) GoString() string               { return redacted }
func (Leaf) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }

func IssueAuthority(key [32]byte, m AuthorityMaterial, entropy io.Reader) (Sealed, error) {
	defer clear(key[:])
	if entropy == nil {
		entropy = rand.Reader
	}
	if !validAuthority(m) || zeroBytes(key[:]) {
		return Sealed{}, ErrInvalid
	}
	plain, err := newAuthority(m, entropy)
	if err != nil {
		return Sealed{}, ErrInvalid
	}
	defer clear(plain)
	return seal(m.KeyID, key, authorityAAD(m), plain, entropy)
}

func OpenAuthority(key [32]byte, m AuthorityMaterial, sealed Sealed) (Authority, error) {
	defer clear(key[:])
	if !validAuthority(m) {
		return Authority{}, ErrInvalid
	}
	plain, err := open(m.KeyID, key, authorityAAD(m), sealed)
	if err != nil {
		return Authority{}, ErrInvalid
	}
	defer clear(plain)
	return parseAuthority(plain)
}

func IssueServer(key [32]byte, authority Sealed, am AuthorityMaterial, m ServerMaterial, entropy io.Reader) (Sealed, error) {
	defer clear(key[:])
	if entropy == nil {
		entropy = rand.Reader
	}
	if !sameAuthority(am, m) || zeroBytes(key[:]) {
		return Sealed{}, ErrInvalid
	}
	opened, err := OpenAuthority(key, am, authority)
	if err != nil {
		return Sealed{}, ErrInvalid
	}
	plain, err := newServerCertificate(opened, m, entropy)
	if err != nil {
		return Sealed{}, ErrInvalid
	}
	defer clear(plain)
	return seal(m.KeyID, key, serverAAD(m), plain, entropy)
}

func OpenServer(key [32]byte, m ServerMaterial, sealed Sealed) (Leaf, error) {
	defer clear(key[:])
	if !validServer(m) {
		return Leaf{}, ErrInvalid
	}
	plain, err := open(m.KeyID, key, serverAAD(m), sealed)
	if err != nil {
		return Leaf{}, ErrInvalid
	}
	defer clear(plain)
	return parseLeaf(plain, x509.ExtKeyUsageServerAuth)
}

func IssueClient(key [32]byte, authority Sealed, am AuthorityMaterial, m Material, entropy io.Reader) (Issued, error) {
	defer clear(key[:])
	if entropy == nil {
		entropy = rand.Reader
	}
	if !validAuthority(am) || !validMaterial(m) || m.KeyID != am.KeyID || m.NodeID != am.NodeID || m.ResourceID == am.AuthorityID || zeroBytes(key[:]) {
		return Issued{}, ErrInvalid
	}
	opened, err := OpenAuthority(key, am, authority)
	if err != nil {
		return Issued{}, ErrInvalid
	}
	plainCert, err := newClientCertificate(opened, m, entropy)
	if err != nil {
		return Issued{}, ErrInvalid
	}
	plainPassword, err := newPassword(entropy)
	if err != nil {
		clear(plainCert)
		return Issued{}, ErrInvalid
	}
	return sealClient(key, m, plainCert, plainPassword, entropy)
}

func IssueClientPassword(key [32]byte, authority Sealed, am AuthorityMaterial, m Material, plain []byte, entropy io.Reader) (Issued, error) {
	defer clear(key[:])
	if entropy == nil {
		entropy = rand.Reader
	}
	if !validAuthority(am) || !validMaterial(m) || m.KeyID != am.KeyID || m.NodeID != am.NodeID || m.ResourceID == am.AuthorityID || zeroBytes(key[:]) || !passwordAccepted(plain) {
		return Issued{}, ErrInvalid
	}
	opened, err := OpenAuthority(key, am, authority)
	if err != nil {
		return Issued{}, ErrInvalid
	}
	plainCert, err := newClientCertificate(opened, m, entropy)
	if err != nil {
		return Issued{}, ErrInvalid
	}
	chosen := append([]byte(nil), plain...)
	return sealClient(key, m, plainCert, chosen, entropy)
}

func validAuthority(m AuthorityMaterial) bool {
	return command.ValidID(m.KeyID) && command.ValidID(m.NodeID) && command.ValidID(m.AuthorityID) &&
		m.Generation > 0 && m.Revision > 0 && m.Version > 0 && !m.Now.IsZero()
}

func validServer(m ServerMaterial) bool {
	return command.ValidID(m.KeyID) && command.ValidID(m.NodeID) && command.ValidID(m.AuthorityID) && command.ValidID(m.ServerID) &&
		m.ServerID != m.AuthorityID && m.Generation > 0 && m.Revision > 0 && m.Version > 0 && !m.Now.IsZero()
}

func sameAuthority(am AuthorityMaterial, m ServerMaterial) bool {
	return validAuthority(am) && validServer(m) && m.KeyID == am.KeyID && m.NodeID == am.NodeID && m.AuthorityID == am.AuthorityID
}

func newAuthority(m AuthorityMaterial, entropy io.Reader) ([]byte, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), entropy)
	if err != nil {
		return nil, ErrInvalid
	}
	template := &x509.Certificate{
		SerialNumber: serial(entropy), Subject: pkix.Name{CommonName: m.AuthorityID},
		NotBefore: m.Now.Add(-time.Minute).UTC(), NotAfter: m.Now.Add(825 * 24 * time.Hour).UTC(),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
	}
	if template.SerialNumber == nil || !template.NotBefore.Before(template.NotAfter) {
		return nil, ErrInvalid
	}
	caDER, err := x509.CreateCertificate(entropy, template, template, caKey.Public(), caKey)
	if err != nil {
		return nil, ErrInvalid
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(keyDER)
	return packParts(caDER, keyDER), nil
}

func newClientCertificate(authority Authority, m Material, entropy io.Reader) ([]byte, error) {
	certDER, keyDER, err := signLeaf(authority.CA, authority.Key, m.ResourceID, x509.ExtKeyUsageClientAuth, m.Now, entropy)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(keyDER)
	return packCertificate(authority.CA.Raw, certDER, keyDER), nil
}

func newServerCertificate(authority Authority, m ServerMaterial, entropy io.Reader) ([]byte, error) {
	certDER, keyDER, err := signLeaf(authority.CA, authority.Key, m.ServerID, x509.ExtKeyUsageServerAuth, m.Now, entropy)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(keyDER)
	return packParts(authority.CA.Raw, certDER, keyDER), nil
}

func signLeaf(ca *x509.Certificate, caKey *ecdsa.PrivateKey, commonName string, use x509.ExtKeyUsage, now time.Time, entropy io.Reader) ([]byte, []byte, error) {
	if ca == nil || caKey == nil || commonName == "" {
		return nil, nil, ErrInvalid
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), entropy)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	start := now.Add(-time.Minute).UTC()
	life := 825 * 24 * time.Hour
	if use == x509.ExtKeyUsageClientAuth {
		life = 730 * 24 * time.Hour
	}
	end := now.Add(life).UTC()
	if start.Before(ca.NotBefore) {
		start = ca.NotBefore.UTC()
	}
	if end.After(ca.NotAfter) {
		end = ca.NotAfter.UTC()
	}
	template := &x509.Certificate{
		SerialNumber: serial(entropy), Subject: pkix.Name{CommonName: commonName},
		NotBefore: start, NotAfter: end, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{use}, BasicConstraintsValid: true,
	}
	if template.SerialNumber == nil || !template.NotBefore.Before(template.NotAfter) {
		return nil, nil, ErrInvalid
	}
	certDER, err := x509.CreateCertificate(entropy, template, ca, key.Public(), caKey)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	return certDER, keyDER, nil
}

func parseAuthority(plain []byte) (Authority, error) {
	parts, err := unpack(plain, 2)
	if err != nil {
		return Authority{}, ErrInvalid
	}
	defer clear(parts[1])
	ca, err := x509.ParseCertificate(parts[0])
	if err != nil || !ca.IsCA {
		clear(parts[0])
		return Authority{}, ErrInvalid
	}
	parsed, err := x509.ParsePKCS8PrivateKey(parts[1])
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || !key.PublicKey.Equal(ca.PublicKey) {
		return Authority{}, ErrInvalid
	}
	return Authority{CA: ca, Key: key}, nil
}

func parseLeaf(plain []byte, use x509.ExtKeyUsage) (Leaf, error) {
	parts, err := unpack(plain, 3)
	if err != nil {
		return Leaf{}, ErrInvalid
	}
	defer clear(parts[2])
	ca, err := x509.ParseCertificate(parts[0])
	if err != nil || !ca.IsCA {
		clear(parts[0])
		clear(parts[1])
		return Leaf{}, ErrInvalid
	}
	cert, err := x509.ParseCertificate(parts[1])
	if err != nil || cert.IsCA || cert.CheckSignatureFrom(ca) != nil || !hasUse(cert, use) || hasUse(cert, otherUse(use)) {
		clear(parts[1])
		return Leaf{}, ErrInvalid
	}
	parsed, err := x509.ParsePKCS8PrivateKey(parts[2])
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || !key.PublicKey.Equal(cert.PublicKey) {
		return Leaf{}, ErrInvalid
	}
	return Leaf{CA: ca, Cert: cert, Key: key}, nil
}

func hasUse(cert *x509.Certificate, use x509.ExtKeyUsage) bool {
	for _, item := range cert.ExtKeyUsage {
		if item == use {
			return true
		}
	}
	return false
}

func otherUse(use x509.ExtKeyUsage) x509.ExtKeyUsage {
	if use == x509.ExtKeyUsageServerAuth {
		return x509.ExtKeyUsageClientAuth
	}
	return x509.ExtKeyUsageServerAuth
}

func authorityAAD(m AuthorityMaterial) []byte {
	return labeledAAD(authorityKind, []string{m.KeyID, m.AuthorityID, m.NodeID}, []uint64{uint64(m.Generation), uint64(m.Revision), uint64(m.Version)})
}

func serverAAD(m ServerMaterial) []byte {
	return labeledAAD(serverKind, []string{m.KeyID, m.ServerID, m.AuthorityID, m.NodeID}, []uint64{uint64(m.Generation), uint64(m.Revision), uint64(m.Version)})
}

func labeledAAD(kind string, labels []string, nums []uint64) []byte {
	out := make([]byte, 0, 256)
	out = append(out, "APADANA\x00openvpn-seal\x00v1\x00"...)
	out = append(out, sealVersion)
	out = binary.BigEndian.AppendUint16(out, uint16(len(kind)))
	out = append(out, kind...)
	for _, label := range labels {
		out = binary.BigEndian.AppendUint16(out, uint16(len(label)))
		out = append(out, label...)
	}
	for _, n := range nums {
		out = binary.BigEndian.AppendUint64(out, n)
	}
	sum := sha256.Sum256(out)
	return append([]byte(nil), sum[:]...)
}
