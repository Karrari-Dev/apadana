package openvpn

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"
	"unicode/utf8"

	"apadana.local/apadana/internal/domain/command"
)

const (
	certificateKind = "openvpn.certificate.v1"
	passwordKind    = "openvpn.password.v1"
	passwordLength  = 20
	sealVersion     = 1
)

const passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
const typedPasswordMax = 256

type Material struct {
	KeyID, NodeID, ResourceID           string
	Generation, CredentialRevision      int64
	CertificateID, PasswordID           string
	CertificateVersion, PasswordVersion int64
	Now                                 time.Time
}

type Sealed struct {
	Version    uint8
	KeyID      string
	Nonce      [12]byte
	Ciphertext []byte
}

func (Sealed) String() string                 { return redacted }
func (Sealed) GoString() string               { return redacted }
func (Sealed) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }

type Issued struct {
	Client      ClientSpec
	Certificate Sealed
	Password    Sealed
}

func (Issued) String() string                 { return redacted }
func (Issued) GoString() string               { return redacted }
func (Issued) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }

type Certificate struct {
	CA     *x509.Certificate
	Client *x509.Certificate
	Key    *ecdsa.PrivateKey
}

func (Certificate) String() string                 { return redacted }
func (Certificate) GoString() string               { return redacted }
func (Certificate) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }

func Issue(key [32]byte, m Material, entropy io.Reader) (Issued, error) {
	defer clear(key[:])
	if entropy == nil {
		entropy = rand.Reader
	}
	if !validMaterial(m) || zeroBytes(key[:]) {
		return Issued{}, ErrInvalid
	}
	plainCert, err := newCertificate(m, entropy)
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

func sealClient(key [32]byte, m Material, plainCert, plainPassword []byte, entropy io.Reader) (Issued, error) {
	defer clear(plainCert)
	defer clear(plainPassword)
	certificate, err := seal(m.KeyID, key, aad(m, m.CertificateID, m.CertificateVersion, certificateKind), plainCert, entropy)
	if err != nil {
		return Issued{}, ErrInvalid
	}
	password, err := seal(m.KeyID, key, aad(m, m.PasswordID, m.PasswordVersion, passwordKind), plainPassword, entropy)
	if err != nil {
		clear(certificate.Ciphertext)
		return Issued{}, ErrInvalid
	}
	return Issued{
		Client: ClientSpec{
			CertificateRef: SecretRef{ID: m.CertificateID, Version: m.CertificateVersion},
			PasswordRef:    SecretRef{ID: m.PasswordID, Version: m.PasswordVersion},
		},
		Certificate: certificate,
		Password:    password,
	}, nil
}

func OpenCertificate(key [32]byte, m Material, sealed Sealed) (Certificate, error) {
	defer clear(key[:])
	plain, err := open(m.KeyID, key, aad(m, m.CertificateID, m.CertificateVersion, certificateKind), sealed)
	if err != nil {
		return Certificate{}, ErrInvalid
	}
	defer clear(plain)
	return parseCertificate(plain)
}

func SealClientPassword(key [32]byte, m Material, plain []byte, entropy io.Reader) (Sealed, error) {
	defer clear(key[:])
	if entropy == nil {
		entropy = rand.Reader
	}
	if !validMaterial(m) || zeroBytes(key[:]) || !passwordAccepted(plain) {
		return Sealed{}, ErrInvalid
	}
	chosen := append([]byte(nil), plain...)
	defer clear(chosen)
	return seal(m.KeyID, key, aad(m, m.PasswordID, m.PasswordVersion, passwordKind), chosen, entropy)
}

func OpenPassword(key [32]byte, m Material, sealed Sealed) ([]byte, error) {
	defer clear(key[:])
	plain, err := open(m.KeyID, key, aad(m, m.PasswordID, m.PasswordVersion, passwordKind), sealed)
	if err != nil {
		return nil, ErrInvalid
	}
	if !passwordAccepted(plain) {
		clear(plain)
		return nil, ErrInvalid
	}
	return plain, nil
}

func validMaterial(m Material) bool {
	return command.ValidID(m.KeyID) && command.ValidID(m.NodeID) && command.ValidID(m.ResourceID) &&
		command.ValidID(m.CertificateID) && command.ValidID(m.PasswordID) && m.CertificateID != m.PasswordID &&
		m.Generation > 0 && m.CredentialRevision > 0 && m.CertificateVersion > 0 && m.PasswordVersion > 0 &&
		!m.Now.IsZero()
}

func newCertificate(m Material, entropy io.Reader) ([]byte, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), entropy)
	if err != nil {
		return nil, ErrInvalid
	}
	caTemplate := &x509.Certificate{
		SerialNumber: serial(entropy), Subject: pkix.Name{CommonName: m.ResourceID},
		NotBefore: m.Now.Add(-time.Minute).UTC(), NotAfter: m.Now.Add(825 * 24 * time.Hour).UTC(),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
	}
	if caTemplate.SerialNumber == nil {
		return nil, ErrInvalid
	}
	caDER, err := x509.CreateCertificate(entropy, caTemplate, caTemplate, caKey.Public(), caKey)
	if err != nil {
		return nil, ErrInvalid
	}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), entropy)
	if err != nil {
		return nil, ErrInvalid
	}
	clientEnd := m.Now.Add(730 * 24 * time.Hour).UTC()
	if clientEnd.After(caTemplate.NotAfter) {
		clientEnd = caTemplate.NotAfter
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: serial(entropy), Subject: pkix.Name{CommonName: m.ResourceID},
		NotBefore: caTemplate.NotBefore, NotAfter: clientEnd,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	if clientTemplate.SerialNumber == nil {
		return nil, ErrInvalid
	}
	clientDER, err := x509.CreateCertificate(entropy, clientTemplate, caTemplate, clientKey.Public(), caKey)
	if err != nil {
		return nil, ErrInvalid
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(keyDER)
	return packCertificate(caDER, clientDER, keyDER), nil
}

func serial(entropy io.Reader) *big.Int {
	var raw [16]byte
	if _, err := io.ReadFull(entropy, raw[:]); err != nil {
		return nil
	}
	raw[0] &= 0x7f
	if zeroBytes(raw[:]) {
		raw[15] = 1
	}
	return new(big.Int).SetBytes(raw[:])
}

func packCertificate(ca, client, key []byte) []byte {
	return packParts(ca, client, key)
}

func packParts(parts ...[]byte) []byte {
	n := 0
	for _, part := range parts {
		n += 4 + len(part)
	}
	out := make([]byte, 0, n)
	for _, part := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(part)))
		out = append(out, part...)
	}
	return out
}

func unpack(plain []byte, count int) ([][]byte, error) {
	rest := plain
	out := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		part, next, ok := takePart(rest)
		if !ok {
			return nil, ErrInvalid
		}
		out = append(out, append([]byte(nil), part...))
		rest = next
	}
	if len(rest) != 0 {
		return nil, ErrInvalid
	}
	return out, nil
}

func ClientDue(cert *x509.Certificate, now time.Time) bool {
	if cert == nil || now.IsZero() {
		return true
	}
	return !cert.NotAfter.After(now.Add(90 * 24 * time.Hour))
}

func parseCertificate(plain []byte) (Certificate, error) {
	caDER, rest, ok := takePart(plain)
	if !ok {
		return Certificate{}, ErrInvalid
	}
	clientDER, rest, ok := takePart(rest)
	if !ok {
		return Certificate{}, ErrInvalid
	}
	keyDER, rest, ok := takePart(rest)
	if !ok || len(rest) != 0 {
		return Certificate{}, ErrInvalid
	}
	caDER = append([]byte(nil), caDER...)
	clientDER = append([]byte(nil), clientDER...)
	keyDER = append([]byte(nil), keyDER...)
	defer clear(keyDER)
	ca, err := x509.ParseCertificate(caDER)
	if err != nil || !ca.IsCA {
		return Certificate{}, ErrInvalid
	}
	client, err := x509.ParseCertificate(clientDER)
	if err != nil || client.IsCA || client.CheckSignatureFrom(ca) != nil {
		return Certificate{}, ErrInvalid
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyDER)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || !key.PublicKey.Equal(client.PublicKey) {
		return Certificate{}, ErrInvalid
	}
	return Certificate{CA: ca, Client: client, Key: key}, nil
}

func takePart(in []byte) ([]byte, []byte, bool) {
	if len(in) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(in[:4])
	if uint64(n) > uint64(len(in)-4) || n == 0 {
		return nil, nil, false
	}
	return in[4 : 4+n], in[4+n:], true
}

func newPassword(entropy io.Reader) ([]byte, error) {
	out := make([]byte, passwordLength)
	var draw [1]byte
	limit := 256 - (256 % len(passwordAlphabet))
	attempts := 0
	for i := 0; i < passwordLength; {
		attempts++
		if attempts > passwordLength*8 {
			clear(out)
			return nil, ErrInvalid
		}
		if _, err := io.ReadFull(entropy, draw[:]); err != nil {
			clear(out)
			return nil, ErrInvalid
		}
		if int(draw[0]) >= limit {
			continue
		}
		out[i] = passwordAlphabet[int(draw[0])%len(passwordAlphabet)]
		i++
	}
	return out, nil
}

func PasswordAccepted(plain []byte) bool {
	return passwordAccepted(plain)
}

func passwordAccepted(plain []byte) bool {
	return passwordShape(plain, "\r\n")
}

func passwordShape(plain []byte, separators string) bool {
	if !utf8.Valid(plain) {
		return false
	}
	n := utf8.RuneCount(plain)
	if n < 4 || n > typedPasswordMax {
		return false
	}
	return !strings.ContainsAny(string(plain), separators)
}

func seal(keyID string, key [32]byte, aad, plain []byte, entropy io.Reader) (Sealed, error) {
	aead, err := gcm(key)
	if err != nil || len(plain) == 0 || len(plain) > 16384 {
		return Sealed{}, ErrInvalid
	}
	var nonce [12]byte
	if _, err = io.ReadFull(entropy, nonce[:]); err != nil {
		return Sealed{}, ErrInvalid
	}
	return Sealed{Version: sealVersion, KeyID: keyID, Nonce: nonce, Ciphertext: aead.Seal(nil, nonce[:], plain, aad)}, nil
}

func open(keyID string, key [32]byte, aad []byte, sealed Sealed) ([]byte, error) {
	if sealed.Version != sealVersion || sealed.KeyID != keyID || len(sealed.Ciphertext) == 0 || len(sealed.Ciphertext) > 16384+16 {
		return nil, ErrInvalid
	}
	aead, err := gcm(key)
	if err != nil {
		return nil, ErrInvalid
	}
	plain, err := aead.Open(nil, sealed.Nonce[:], sealed.Ciphertext, aad)
	if err != nil {
		clear(plain)
		return nil, ErrInvalid
	}
	return plain, nil
}

func gcm(key [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, ErrInvalid
	}
	return cipher.NewGCM(block)
}

func aad(m Material, secretID string, version int64, kind string) []byte {
	out := make([]byte, 0, 256)
	out = append(out, "APADANA\x00openvpn-seal\x00v1\x00"...)
	out = append(out, sealVersion)
	for _, s := range []string{m.KeyID, secretID, m.NodeID, m.ResourceID, kind} {
		out = binary.BigEndian.AppendUint16(out, uint16(len(s)))
		out = append(out, s...)
	}
	out = binary.BigEndian.AppendUint64(out, uint64(m.Generation))
	out = binary.BigEndian.AppendUint64(out, uint64(m.CredentialRevision))
	out = binary.BigEndian.AppendUint64(out, uint64(version))
	sum := sha256.Sum256(out)
	return append([]byte(nil), sum[:]...)
}

func zeroBytes(b []byte) bool {
	var v byte
	for _, x := range b {
		v |= x
	}
	return v == 0
}
