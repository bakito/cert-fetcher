package jks

import (
	"crypto/x509"
	"fmt"
	"io"
	"net/url"
	"os"
	"reflect"
	"strings"
	"time"

	keystore "github.com/pavlo-v-chernykh/keystore-go/v4"

	c "github.com/bakito/cert-fetcher/cert"
)

var out io.Writer = os.Stdout // modified during testing

// Export the certificates from the target URL into java keystore file.
func Export(targetURL string, certIndexes []int, jksSource, jksPassword, outputFile string) error {
	certs, err := c.FetchCertificates(targetURL)
	if err != nil {
		return err
	}
	return exportCerts(certs, targetURL, certIndexes, jksSource, jksPassword, outputFile)
}

func exportCerts(
	certs []*x509.Certificate,
	targetURL string,
	certIndexes []int,
	jksSource,
	jksPassword,
	outputFile string,
) error {
	additional := ""
	// keep the aliases of an existing keystore as they are, otherwise entries with upper case aliases can not be looked up
	ks := keystore.New(keystore.WithCaseExactAliases())
	if jksSource != "" {
		// #nosec G304
		s, err := os.Open(jksSource)
		if err != nil {
			return err
		}
		defer closeIt(s)
		if err := ks.Load(s, []byte(jksPassword)); err != nil {
			return err
		}
		additional = " additional"
		_, _ = fmt.Fprintf(out, "Using existing java keystore %s to add the new certificates\n", jksSource)
	}

	cnt := 0
	for i, cert := range certs {
		if c.IsToExport(certIndexes, i) {
			if !alreadyContained(ks, cert, i) {
				c.PrintAdd(i, cert)
				ce := keystore.TrustedCertificateEntry{
					CreationTime: time.Now(),
					Certificate: keystore.Certificate{
						Content: cert.Raw,
						Type:    "X.509",
					},
				}
				if err := ks.SetTrustedCertificateEntry(alias(cert), ce); err != nil {
					return err
				}
				cnt++
			}
		} else {
			c.PrintSkip(i, cert)
		}
	}

	var fileName string
	if outputFile != "" {
		fileName = outputFile
	} else {
		u, _ := url.Parse(targetURL)
		fileName = u.Host + ".jks"
	}

	//nolint:gosec // G703
	k, _ := os.Create(fileName)
	defer closeIt(k)
	if err := ks.Store(k, []byte(jksPassword)); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "java keystore file %s with %d%s certificate(s) created.\n", fileName, cnt, additional)
	return err
}

func alias(cert *x509.Certificate) string {
	if cert.Issuer.CommonName == "" || cert.Subject.CommonName == cert.Issuer.CommonName {
		return strings.ToLower(cert.Subject.CommonName)
	}
	return strings.ToLower(fmt.Sprintf("%s (%s)", cert.Subject.CommonName, cert.Issuer.CommonName))
}

func alreadyContained(ks keystore.KeyStore, cert *x509.Certificate, index int) bool {
	for _, a := range ks.Aliases() {
		if tce, err := ks.GetTrustedCertificateEntry(a); err == nil {
			if reflect.DeepEqual(cert.Raw, tce.Certificate.Content) {
				c.PrintSkipDetailed(index, cert, fmt.Sprintf("that is already contained with alias '%s'", a))
				return true
			}
		}
	}
	return false
}

func closeIt(s *os.File) {
	_ = s.Close()
}
