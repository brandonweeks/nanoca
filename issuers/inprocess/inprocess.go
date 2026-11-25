package inprocess

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/brandonweeks/nanoca"
	"github.com/brandonweeks/nanoca/certutil"
)

// Issuer implements the CertificateIssuer interface with a basic certificate generation approach
type Issuer struct {
	caCert   *x509.Certificate
	signer   crypto.Signer
	chainRaw [][]byte
}

// New creates a new in-process certificate issuer.
//
// issuerCert is the certificate whose key (signer) signs issued leaves. rest
// continues the chain toward the root: rest[0] certifies issuerCert, and so on.
// The full chain is stored on each issued certificate; the ACME certificate
// response omits a trailing self-signed root at serve time per RFC 8555
// Section 7.4.2 (see nanoca.Certificate.ServedChain).
//
//	New(signer, root)               // root signs leaves; serves leaf only
//	New(signer, intermediate, root) // intermediate signs leaves; serves leaf + intermediate
func New(signer crypto.Signer, issuerCert *x509.Certificate, rest ...*x509.Certificate) (*Issuer, error) {
	chain := append([]*x509.Certificate{issuerCert}, rest...)
	chainRaw := make([][]byte, len(chain))
	for i, c := range chain {
		if c == nil {
			return nil, errors.New("issuing certificate chain contains a nil certificate")
		}
		chainRaw[i] = c.Raw
	}
	return &Issuer{
		caCert:   issuerCert,
		signer:   signer,
		chainRaw: chainRaw,
	}, nil
}

// IssueCertificate creates a certificate from CSR and device information.
//
// With no deviceInfos, an order on an unattested-only CA (see
// nanoca.UnattestedAuthorizer), the certificate names no device and the CSR
// key must pass checkUnattestedKey.
func (i *Issuer) IssueCertificate(_ context.Context, csr *x509.CertificateRequest, deviceInfos []*nanoca.DeviceInfo) (*nanoca.Certificate, error) {
	if len(deviceInfos) == 0 {
		if err := checkUnattestedKey(csr.PublicKey); err != nil {
			return nil, err
		}
	}

	now := time.Now()
	template := &x509.Certificate{
		Subject:               csr.Subject,
		NotBefore:             now,
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	sanExt, err := certutil.BuildSANExtension(deviceInfos, csr)
	if err != nil {
		return nil, fmt.Errorf("failed to build SAN extension: %w", err)
	}
	if sanExt != nil {
		template.ExtraExtensions = append(template.ExtraExtensions, *sanExt)
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, i.caCert, csr.PublicKey, i.signer)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	x509Cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("failed to parse generated certificate: %w", err)
	}

	return &nanoca.Certificate{
		Certificate:  x509Cert,
		Raw:          certDER,
		SerialNumber: x509Cert.SerialNumber.String(),
		ChainRaw:     i.chainRaw,
	}, nil
}

// checkUnattestedKey holds a CSR key that no attestation vouches for to a
// minimum strength: ECDSA P-256, P-384 or P-521, or RSA of at least 2048
// bits. The error is badCSR, so the order stays ready for a stronger key.
func checkUnattestedKey(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() || k.Curve == elliptic.P384() || k.Curve == elliptic.P521() {
			return nil
		}
	case *rsa.PublicKey:
		if k.N.BitLen() >= 2048 {
			return nil
		}
	}
	return nanoca.BadCSR("CSR key must be ECDSA P-256 or stronger, or RSA of at least 2048 bits, for a device without attestation")
}
