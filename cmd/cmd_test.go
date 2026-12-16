package cmd

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// run executes the root command with the given arguments and returns the exit code.
func run(t *testing.T, args ...string) int {
	t.Helper()
	code := 0
	bak := exit
	exit = func(c int) { code = c }
	rootCmd.SetArgs(args)
	defer func() {
		exit = bak
		rootCmd.SetArgs(nil)
		outputFile = ""
	}()
	Execute()
	return code
}

func newServer(t *testing.T) *httptest.Server {
	t.Helper()
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(ts.Close)
	return ts
}

func Test_root(t *testing.T) {
	if code := run(t, newServer(t).URL); code != 0 {
		t.Errorf("expected exit code 0, but got %d", code)
	}
}

func Test_root_error(t *testing.T) {
	if code := run(t, "http://foo.bar"); code != 1 {
		t.Errorf("expected exit code 1, but got %d", code)
	}
}

func Test_export(t *testing.T) {
	for _, format := range []string{"pem", "jks"} {
		t.Run(format, func(t *testing.T) {
			outFile := filepath.Join(t.TempDir(), "out")
			if code := run(t, format, newServer(t).URL, "-o", outFile); code != 0 {
				t.Fatalf("expected exit code 0, but got %d", code)
			}
			if info, err := os.Stat(outFile); err != nil {
				t.Error(err)
			} else if info.Size() == 0 {
				t.Error("expected output file not to be empty")
			}
		})
	}
}

func Test_serve_port_in_use(t *testing.T) {
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	if code := run(t, "serve", strconv.Itoa(l.Addr().(*net.TCPAddr).Port)); code != 1 {
		t.Errorf("expected exit code 1, but got %d", code)
	}
}

func Test_args(t *testing.T) {
	tests := []struct {
		name     string
		validate func(args []string) error
		args     []string
		expected string // empty if valid
	}{
		{"url valid", validateURL, []string{"https://foo.bar"}, ""},
		{"url missing", validateURL, nil, "url argument must be provided"},
		{"url too many", validateURL, []string{"https://foo", "https://bar"}, "url argument must be provided"},
		{"url invalid", validateURL, []string{"https://foo bar"}, "url is invalid"},
		{"url not https", validateURL, []string{"http://foo.bar"}, "url schema must be https"},
		{"port valid", validatePort, []string{"8443"}, ""},
		{"port missing", validatePort, nil, "port argument must be provided"},
		{"port invalid", validatePort, []string{"foo"}, "port is invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.validate(tt.args)
			if tt.expected == "" {
				if err != nil {
					t.Errorf("expected no error, but got %v", err)
				}
				return
			}
			if err == nil || !strings.HasPrefix(err.Error(), tt.expected) {
				t.Errorf("expected error %q, but got %v", tt.expected, err)
			}
		})
	}
}

func validateURL(args []string) error {
	return urlArg(rootCmd, args)
}

func validatePort(args []string) error {
	return serveCmd.Args(serveCmd, args)
}
