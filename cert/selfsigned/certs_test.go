package selfsigned

import (
	"crypto/rsa"
	"crypto/x509"
	"testing"
)

func Test_New(t *testing.T) {
	for _, host := range []string{"foo.bar", "192.0.2.1"} {
		t.Run(host, func(t *testing.T) {
			t.Setenv("HOSTNAME", host)

			cert, err := New()
			if err != nil {
				t.Fatalf("expected no error, but got %v", err)
			}
			x, err := x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			if err := x.VerifyHostname(host); err != nil {
				t.Errorf("expected certificate to be valid for %s, but got %v", host, err)
			}
			if x.SerialNumber.Sign() <= 0 {
				t.Errorf("expected a positive serial number, but got %v", x.SerialNumber)
			}
			if !cert.PrivateKey.(*rsa.PrivateKey).PublicKey.Equal(x.PublicKey) {
				t.Error("expected the private key to match the certificate")
			}
		})
	}
}

func Test_New_invalid_host(t *testing.T) {
	t.Setenv("HOSTNAME", "f\u00f6\u00f6") // only ASCII is allowed in DNS names

	if _, err := New(); err == nil {
		t.Error("expected error, but got nil")
	}
}

func Test_newCert_invalid_key_size(t *testing.T) {
	if _, err := newCert("foo.bar", 1); err == nil {
		t.Error("expected error, but got nil")
	}
}
