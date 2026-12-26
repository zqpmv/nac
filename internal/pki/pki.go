// Package pki выпускает сертификаты компьютеров, узлов RADIUS и самого сервера.
//
// Корневой центр подписывает только промежуточный, а тот всё остальное. Компьютеры доверяют
// корневому, поэтому промежуточный можно заменить, не трогая их.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"time"
)

const (
	// RadiusName проверяют компьютеры при входе в сеть, ServerName проверяют узлы RADIUS.
	RadiusName = "nac-radius"
	ServerName = "nac-server"

	rootYears    = 20
	issuingYears = 10
	clientDays   = 730
	nodeDays     = 365
	serverDays   = 90
)

type Pair struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

type Authority struct{ Root, Issuing Pair }

func NewAuthority() (*Authority, error) {
	now := time.Now()
	root, err := issue(ca("NAC Root CA", 1, now.AddDate(rootYears, 0, 0)), nil)
	if err != nil {
		return nil, err
	}
	issuing, err := issue(ca("NAC Issuing CA", 0, now.AddDate(issuingYears, 0, 0)), &root)
	if err != nil {
		return nil, err
	}
	return &Authority{root, issuing}, nil
}

func ca(name string, pathLen int, notAfter time.Time) *x509.Certificate {
	return &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: pathLen, MaxPathLenZero: pathLen == 0,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

func leaf(name string, days int, usage x509.ExtKeyUsage) *x509.Certificate {
	return &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotAfter: time.Now().AddDate(0, 0, days),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
}

func issue(t *x509.Certificate, parent *Pair) (Pair, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Pair{}, err
	}
	if parent == nil {
		parent = &Pair{t, key}
	}
	cert, err := sign(t, *parent, &key.PublicKey)
	return Pair{cert, key}, err
}

func sign(t *x509.Certificate, parent Pair, pub any) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, err
	}
	t.SerialNumber = serial.Add(serial, big.NewInt(1))
	t.NotBefore = time.Now().Add(-time.Hour)
	if parent.Cert != t && t.NotAfter.After(parent.Cert.NotAfter) {
		t.NotAfter = parent.Cert.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, t, parent.Cert, pub, parent.Key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// IssueClient выпускает сертификат компьютера.
func (a *Authority) IssueClient(name string) (Pair, error) {
	return issue(leaf(name, clientDays, x509.ExtKeyUsageClientAuth), &a.Issuing)
}

// IssueServer выпускает сертификат сервера для узлов или для панели. В names могут быть имена и IP-адреса.
// Цепочка включает корневой сертификат.
func (a *Authority) IssueServer(names ...string) (*tls.Certificate, error) {
	t := leaf(names[0], serverDays, x509.ExtKeyUsageServerAuth)
	t.DNSNames = nil
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else {
			t.DNSNames = append(t.DNSNames, name)
		}
	}
	p, err := issue(t, &a.Issuing)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{
		Certificate: [][]byte{p.Cert.Raw, a.Issuing.Cert.Raw, a.Root.Cert.Raw},
		PrivateKey:  p.Key, Leaf: p.Cert,
	}, nil
}

// SignNode подписывает ключ узла RADIUS. Имя из запроса не используется: у всех узлов оно одно.
func (a *Authority) SignNode(csrDER []byte) (*x509.Certificate, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	if k, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		return nil, errors.New("node key must be ECDSA P-256")
	}
	return sign(leaf(RadiusName, nodeDays, x509.ExtKeyUsageServerAuth), a.Issuing, csr.PublicKey)
}

// Fingerprint возвращает SHA-256 корневого сертификата.
func (a *Authority) Fingerprint() string { return Fingerprint(a.Root.Cert) }

func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

func PEM(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}
