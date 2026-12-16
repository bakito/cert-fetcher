package pem_test

import (
	"bytes"
	stdpem "encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/bakito/cert-fetcher/cert/pem"
)

func Test_Export(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
	}))
	defer ts.Close()

	outFile := "test-cert.pem"
	err := pem.ExportTo(ts.URL, []int{0}, outFile)
	if err != nil {
		t.Errorf("expected no error, but got %v", err)
	}
	_ = os.Remove("test-cert.pem")
}

func Test_ExportTo_default_file_name(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()
	t.Chdir(t.TempDir())

	if err := pem.ExportTo(ts.URL, nil, ""); err != nil {
		t.Fatalf("expected no error, but got %v", err)
	}

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(u.Host + ".pem")
	if err != nil {
		t.Fatal(err)
	}
	block, rest := stdpem.Decode(data)
	if block == nil {
		t.Fatalf("expected a pem block, but got %q", data)
	}
	if block.Type != "CERTIFICATE" || !bytes.Equal(block.Bytes, ts.Certificate().Raw) {
		t.Error("expected the pem file to contain the server certificate")
	}
	if len(rest) != 0 {
		t.Errorf("expected exactly one pem block, but got additional data %q", rest)
	}
}

func Test_ExportTo_fetch_error(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	ts.Close() // nothing is listening anymore

	outFile := filepath.Join(t.TempDir(), "out.pem")
	if err := pem.ExportTo(ts.URL, nil, outFile); err == nil {
		t.Error("expected error, but got nil")
	}
	if _, err := os.Stat(outFile); !os.IsNotExist(err) {
		t.Errorf("expected no output file to be created, but got %v", err)
	}
}

func Test_ExportTo_target_not_writable(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()

	err := pem.ExportTo(ts.URL, nil, filepath.Join(t.TempDir(), "missing", "out.pem"))
	if !os.IsNotExist(err) {
		t.Errorf("expected a not exist error, but got %v", err)
	}
}
