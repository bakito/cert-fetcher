package test_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/bakito/cert-fetcher/cert/test"
)

// fakeTB records the failure instead of failing the test.
type fakeTB struct {
	testing.TB

	failure string
}

func (*fakeTB) Helper() {}

func (f *fakeTB) Fatal(args ...any) {
	f.failure = fmt.Sprint(args...)
	panic(f)
}

func (f *fakeTB) Fatalf(format string, args ...any) {
	f.failure = fmt.Sprintf(format, args...)
	panic(f)
}

func Test_NewCert(t *testing.T) {
	if cn := test.NewCert(t).Subject.CommonName; cn != "GeoTrust Global CA" {
		t.Errorf("unexpected common name %q", cn)
	}
}

func Test_ParseCert_invalid(t *testing.T) {
	tests := []struct {
		name, data, expected string
	}{
		{"no pem", "foo", "failed to decode PEM block"},
		{
			"no certificate",
			"-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----",
			"failed to parse certificate",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tb := &fakeTB{TB: t}
			func() {
				defer func() {
					if r := recover(); r != nil && r != any(tb) {
						panic(r)
					}
				}()
				test.ParseCert(tb, tt.data)
			}()
			if !strings.HasPrefix(tb.failure, tt.expected) {
				t.Errorf("expected failure %q, but got %q", tt.expected, tb.failure)
			}
		})
	}
}
