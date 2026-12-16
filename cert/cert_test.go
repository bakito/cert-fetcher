package cert

import (
	"bytes"
)

func MockPrintTarget() (*bytes.Buffer, func()) {
	bak := out
	mock := new(bytes.Buffer)
	out = mock
	return mock, func() {
		out = bak
	}
}

// MockFailingPrintTarget lets every write fail with the given error.
func MockFailingPrintTarget(err error) func() {
	bak := out
	out = failingWriter{err: err}
	return func() {
		out = bak
	}
}

type failingWriter struct {
	err error
}

func (w failingWriter) Write([]byte) (int, error) {
	return 0, w.err
}
