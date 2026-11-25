package inprocess

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"

	"github.com/brandonweeks/nanoca"
)

func csrFor(t *testing.T, key crypto.Signer) *x509.CertificateRequest {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "device"}}, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest() error = %v", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("ParseCertificateRequest() error = %v", err)
	}
	return csr
}

// With no attested device nothing vouches for the CSR key, so the issuer
// holds it to a minimum strength. An attested key is the device's own and
// is not second-guessed.
func TestUnattestedKeyFloor(t *testing.T) {
	t.Parallel()

	caCert, signer := createTestCA(t)
	issuer, err := New(signer, caCert)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ecKey := func(c elliptic.Curve) crypto.Signer {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rsaKey := func(bits int) crypto.Signer {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	tests := []struct {
		name string
		key  crypto.Signer
		ok   bool
	}{
		{"P-256", ecKey(elliptic.P256()), true},
		{"P-384", ecKey(elliptic.P384()), true},
		{"P-521", ecKey(elliptic.P521()), true},
		{"RSA-2048", rsaKey(2048), true},
		{"P-224", ecKey(elliptic.P224()), false},
		{"RSA-1024", rsaKey(1024), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			csr := csrFor(t, tt.key)

			_, err := issuer.IssueCertificate(t.Context(), csr, nil)
			if tt.ok && err != nil {
				t.Errorf("unattested: IssueCertificate() error = %v, want issued", err)
			}
			if !tt.ok {
				prob, isProblem := errors.AsType[*nanoca.Problem](err)
				if !isProblem || prob.Status != 400 {
					t.Errorf("unattested: IssueCertificate() error = %v, want a badCSR problem", err)
				}
			}

			attested := []*nanoca.DeviceInfo{{PublicKey: tt.key.Public(), PermanentIdentifier: &nanoca.PermanentIdentifier{Identifier: "SERIAL"}}}
			if _, err := issuer.IssueCertificate(t.Context(), csr, attested); err != nil {
				t.Errorf("attested: IssueCertificate() error = %v, want issued", err)
			}
		})
	}
}
