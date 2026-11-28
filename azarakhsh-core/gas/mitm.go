package gas

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// CA holds the MitmCa root certificate and private key loaded from Android's filesDir.
type CA struct {
	cert    *x509.Certificate
	key     crypto.Signer
	leafKey *rsa.PrivateKey
	cache   sync.Map // host -> *tls.Certificate
}

// LoadCA reads DER X.509 certificate and PKCS#8 private key files written by MitmCa.kt.
func LoadCA(certDERPath, keyPKCS8Path string) (*CA, error) {
	certBytes, err := os.ReadFile(certDERPath)
	if err != nil {
		return nil, err
	}
	keyBytes, err := os.ReadFile(keyPKCS8Path)
	if err != nil {
		return nil, err
	}
	return ParseCA(certBytes, keyBytes)
}

// ParseCA parses raw DER X.509 certificate and PKCS#8 private key bytes.
func ParseCA(certDER, keyPKCS8 []byte) (*CA, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyPKCS8)
	if err != nil {
		return nil, err
	}
	signer, ok := parsedKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("ca private key does not implement crypto.Signer")
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &CA{
		cert:    cert,
		key:     signer,
		leafKey: leafKey,
	}, nil
}

// CertForHost returns a cached or newly signed leaf TLS certificate for host (with HTTP/2 + HTTP/1.1 ALPN).
func (ca *CA) CertForHost(host string) (*tls.Certificate, error) {
	clean := strings.TrimSpace(strings.ToLower(host))
	if clean == "" {
		clean = "localhost"
	}
	if v, ok := ca.cache.Load(clean); ok {
		return v.(*tls.Certificate), nil
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: clean,
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(clean); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{clean}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &ca.leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  ca.leafKey,
	}
	ca.cache.Store(clean, tlsCert)
	return tlsCert, nil
}

// TLSConfigForHost returns a *tls.Config for terminating TLS (h2 + http/1.1) for host.
func (ca *CA) TLSConfigForHost(host string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := host
			if hello != nil && hello.ServerName != "" {
				name = hello.ServerName
			}
			return ca.CertForHost(name)
		},
	}
}

// GenerateEphemeralCA creates a self-signed CA (useful for tests).
func GenerateEphemeralCA() (certDER, keyPKCS8 []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Azarakhsh Test MITM CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	certDER, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}
	keyPKCS8, err = x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return certDER, keyPKCS8, nil
}
