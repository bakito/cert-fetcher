package jks_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/bakito/cert-fetcher/cert/jks"
)

func Test_Export(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
	}))
	defer ts.Close()

	outFile := "test-cert.jks"
	err := jks.Export(ts.URL, []int{0}, "", "changeit", outFile)
	if err != nil {
		t.Errorf("expected no error, but got %v", err)
	}
}

func Test_Export_fetch_error(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	ts.Close() // nothing is listening anymore

	outFile := filepath.Join(t.TempDir(), "out.jks")
	if err := jks.Export(ts.URL, nil, "", "changeit", outFile); err == nil {
		t.Error("expected error, but got nil")
	}
	if _, err := os.Stat(outFile); !os.IsNotExist(err) {
		t.Errorf("expected no output file to be created, but got %v", err)
	}
}
