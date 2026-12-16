package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func Test_main(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()

	bak := os.Args
	defer func() { os.Args = bak }()
	outFile := filepath.Join(t.TempDir(), "out.pem")
	os.Args = []string{"cert-fetcher", "pem", ts.URL, "-o", outFile}

	main()

	if _, err := os.Stat(outFile); err != nil {
		t.Error(err)
	}
}
