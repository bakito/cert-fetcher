package jks

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	keystore "github.com/pavlo-v-chernykh/keystore-go/v4"

	"github.com/bakito/cert-fetcher/cert/test"
)

func Test_exportCerts_min(t *testing.T) {
	out, revert := mockPrintTarget()
	defer revert()

	err := exportCerts([]*x509.Certificate{test.NewCert(t)}, "https://foo.bar", nil, "", "", "")
	if err != nil {
		t.Errorf("expected no error, but got %v", err)
	}
	expected := "java keystore file foo.bar.jks with 1 certificate(s) created.\n"
	if out.String() != expected {
		t.Errorf("expected %q, but got %q", expected, out.String())
	}
	_ = os.Remove("foo.bar.jks")
}

func Test_exportCerts_cert_0_with_name(t *testing.T) {
	out, revert := mockPrintTarget()
	defer revert()

	err := exportCerts([]*x509.Certificate{test.NewCert(t)}, "https://foo.bar", []int{0}, "", "", "file-name.jks")
	if err != nil {
		t.Errorf("expected no error, but got %v", err)
	}
	expected := "java keystore file file-name.jks with 1 certificate(s) created.\n"
	if out.String() != expected {
		t.Errorf("expected %q, but got %q", expected, out.String())
	}
	_ = os.Remove("file-name.jks")
}

func Test_exportCerts_cert_1(t *testing.T) {
	out, revert := mockPrintTarget()
	defer revert()

	err := exportCerts([]*x509.Certificate{test.NewCert(t)}, "https://foo.bar", []int{1}, "", "", "")
	if err != nil {
		t.Errorf("expected no error, but got %v", err)
	}
	expected := "java keystore file foo.bar.jks with 0 certificate(s) created.\n"
	if out.String() != expected {
		t.Errorf("expected %q, but got %q", expected, out.String())
	}
	_ = os.Remove("foo.bar.jks")
}

func Test_exportCerts_to_existing_empty_jks(t *testing.T) {
	out, revert := mockPrintTarget()
	defer revert()

	err := exportCerts([]*x509.Certificate{test.NewCert(t)}, "https://foo.bar", nil, "../../testdata/empty.jks", "changeit", "")
	if err != nil {
		t.Errorf("expected no error, but got %v", err)
	}
	expected := `Using existing java keystore ../../testdata/empty.jks to add the new certificates
java keystore file foo.bar.jks with 1 additional certificate(s) created.
`
	if out.String() != expected {
		t.Errorf("expected %q, but got %q", expected, out.String())
	}
	_ = os.Remove("foo.bar.jks")
}

func Test_exportCerts_to_existing_jks_duplicate(t *testing.T) {
	out, revert := mockPrintTarget()
	defer revert()

	err := exportCerts(
		[]*x509.Certificate{test.NewCert(t)},
		"https://foo.bar",
		nil,
		"../../testdata/geotrust.jks",
		"changeit",
		"",
	)
	if err != nil {
		t.Errorf("expected no error, but got %v", err)
	}
	expected := `Using existing java keystore ../../testdata/geotrust.jks to add the new certificates
java keystore file foo.bar.jks with 0 additional certificate(s) created.
`
	if out.String() != expected {
		t.Errorf("expected %q, but got %q", expected, out.String())
	}
	_ = os.Remove("foo.bar.jks")
}

func Test_exportCerts_to_existing_jks_additional(t *testing.T) {
	out, revert := mockPrintTarget()
	defer revert()

	err := exportCerts(
		[]*x509.Certificate{test.NewCert(t)},
		"https://foo.bar",
		nil,
		"../../testdata/google.jks",
		"changeit",
		"",
	)
	if err != nil {
		t.Errorf("expected no error, but got %v", err)
	}
	expected := `Using existing java keystore ../../testdata/google.jks to add the new certificates
java keystore file foo.bar.jks with 1 additional certificate(s) created.
`
	if out.String() != expected {
		t.Errorf("expected %q, but got %q", expected, out.String())
	}
	_ = os.Remove("foo.bar.jks")
}

// GHSA-j282-pjg5-j643: a keystore without its trailing digest must be rejected.
func Test_exportCerts_source_without_digest(t *testing.T) {
	_, revert := mockPrintTarget()
	defer revert()

	data, err := os.ReadFile("../../testdata/google.jks")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "stripped.jks")
	if err := os.WriteFile(source, data[:len(data)-20], 0o600); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(dir, "out.jks")
	err = exportCerts([]*x509.Certificate{test.NewCert(t)}, "https://foo.bar", nil, source, "changeit", target)
	if err == nil {
		t.Error("expected an error for a keystore without digest, but got none")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("expected no output file to be created, but got %v", err)
	}
}

func Test_exportCerts_duplicate_with_upper_case_alias(t *testing.T) {
	out, revert := mockPrintTarget()
	defer revert()

	cert := test.NewCert(t)
	ks := keystore.New(keystore.WithCaseExactAliases())
	err := ks.SetTrustedCertificateEntry("My-Cert", keystore.TrustedCertificateEntry{
		CreationTime: time.Now(),
		Certificate:  keystore.Certificate{Type: "X.509", Content: cert.Raw},
	})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := ks.Store(&buf, []byte("changeit")); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "source.jks")
	if err := os.WriteFile(source, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(dir, "out.jks")
	if err := exportCerts([]*x509.Certificate{cert}, "https://foo.bar", nil, source, "changeit", target); err != nil {
		t.Fatalf("expected no error, but got %v", err)
	}
	expected := "java keystore file " + target + " with 0 additional certificate(s) created.\n"
	if !bytes.HasSuffix(out.Bytes(), []byte(expected)) {
		t.Errorf("expected output to end with %q, but got %q", expected, out.String())
	}
}

func Test_exportCerts_source_not_found(t *testing.T) {
	source := filepath.Join(t.TempDir(), "missing.jks")
	err := exportCerts([]*x509.Certificate{test.NewCert(t)}, "https://foo.bar", nil, source, "changeit", "")
	if !os.IsNotExist(err) {
		t.Errorf("expected a not exist error, but got %v", err)
	}
}

func Test_exportCerts_invalid_certificate(t *testing.T) {
	target := filepath.Join(t.TempDir(), "out.jks")
	err := exportCerts([]*x509.Certificate{{}}, "https://foo.bar", nil, "", "changeit", target)
	if !errors.Is(err, keystore.ErrEmptyCertificateContent) {
		t.Errorf("expected %v, but got %v", keystore.ErrEmptyCertificateContent, err)
	}
}

func Test_exportCerts_target_not_writable(t *testing.T) {
	target := filepath.Join(t.TempDir(), "missing", "out.jks")
	err := exportCerts([]*x509.Certificate{test.NewCert(t)}, "https://foo.bar", nil, "", "changeit", target)
	if err == nil {
		t.Error("expected error, but got nil")
	}
}

func Test_alias(t *testing.T) {
	tests := []struct {
		name, subject, issuer, expected string
	}{
		{"no issuer", "Foo", "", "foo"},
		{"self-signed", "Foo", "Foo", "foo"},
		{"issued by ca", "Foo", "My CA", "foo (my ca)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := &x509.Certificate{
				Subject: pkix.Name{CommonName: tt.subject},
				Issuer:  pkix.Name{CommonName: tt.issuer},
			}
			if a := alias(cert); a != tt.expected {
				t.Errorf("expected %q, but got %q", tt.expected, a)
			}
		})
	}
}

func mockPrintTarget() (*bytes.Buffer, func()) {
	bak := out
	mock := new(bytes.Buffer)
	out = mock
	return mock, func() {
		out = bak
	}
}
