package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
)

func verify(a *Authority, c *x509.Certificate, name string, usage x509.ExtKeyUsage) error {
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(a.Root.Cert)
	inter.AddCert(a.Issuing.Cert)
	_, err := c.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: name, KeyUsages: []x509.ExtKeyUsage{usage}})
	return err
}

func TestAuthority(t *testing.T) {
	a, err := NewAuthority()
	if err != nil {
		t.Fatal(err)
	}
	pc, err := a.IssueClient("pc-01")
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(a, pc.Cert, "pc-01", x509.ExtKeyUsageClientAuth); err != nil {
		t.Error(err)
	}
	// Компьютер не должен суметь выдать себя за сервер или узел.
	if verify(a, pc.Cert, "pc-01", x509.ExtKeyUsageServerAuth) == nil {
		t.Error("client certificate works as a server one")
	}
	other, _ := NewAuthority()
	if verify(other, pc.Cert, "pc-01", x509.ExtKeyUsageClientAuth) == nil {
		t.Error("foreign certificate accepted")
	}
}

func TestIssueServer(t *testing.T) {
	a, err := NewAuthority()
	if err != nil {
		t.Fatal(err)
	}
	c, err := a.IssueServer("nac.example.com", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	for name, ok := range map[string]bool{"nac.example.com": true, "192.0.2.1": true, RadiusName: false, ServerName: false} {
		if err := verify(a, c.Leaf, name, x509.ExtKeyUsageServerAuth); (err == nil) != ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSignNode(t *testing.T) {
	a, err := NewAuthority()
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "pc-01"}, DNSNames: []string{ServerName}}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	cert, err := a.SignNode(csr)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(a, cert, RadiusName, x509.ExtKeyUsageServerAuth); err != nil {
		t.Error(err)
	}
	if cert.Subject.CommonName != RadiusName || verify(a, cert, ServerName, x509.ExtKeyUsageServerAuth) == nil {
		t.Error("node chose its own name")
	}
	weak, _ := rsa.GenerateKey(rand.Reader, 2048)
	csr, _ = x509.CreateCertificateRequest(rand.Reader, tmpl, weak)
	if _, err := a.SignNode(csr); err == nil {
		t.Error("unexpected key type accepted")
	}
}
