package server

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bakito/cert-fetcher/cert/selfsigned"
)

const timeout = 10 * time.Second

func Test_Serve(t *testing.T) {
	// find a free port
	l := listen(t)
	addr := l.Addr().String()
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()

	// Serve only returns on errors, so it keeps running until the test binary exits
	errs := make(chan error, 1)
	go func() { errs <- Serve(port) }()

	dialer := &tls.Dialer{Config: clientConfig()}
	deadline := time.Now().Add(timeout)
	for {
		conn, err := dialer.DialContext(t.Context(), "tcp", addr)
		if err == nil {
			assertEcho(t, conn)
			_ = conn.Close()
			return
		}
		select {
		case err := <-errs:
			t.Fatalf("expected server to be running, but got %v", err)
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("server is not reachable: %v", err)
		}
	}
}

func Test_Serve_certificate_error(t *testing.T) {
	t.Setenv("HOSTNAME", "f\u00f6\u00f6") // only ASCII is allowed in DNS names

	if err := Serve(0); err == nil {
		t.Error("expected error, but got nil")
	}
}

func Test_Serve_port_in_use(t *testing.T) {
	l := listen(t)
	defer l.Close()

	if err := Serve(l.Addr().(*net.TCPAddr).Port); err == nil {
		t.Error("expected error, but got nil")
	}
}

func Test_acceptClients_stops_when_listener_is_closed(t *testing.T) {
	l := listen(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		acceptClients(l)
	}()
	_ = l.Close()
	wait(t, done)
}

func Test_handleClient_prints_client_certificate(t *testing.T) {
	bak := out
	defer func() { out = bak }()
	buf := new(bytes.Buffer)
	out = buf

	cert := newCert(t)
	clientConn, serverConn := net.Pipe()
	done := handle(tls.Server(serverConn, serverConfig(t)))

	config := clientConfig()
	config.Certificates = []tls.Certificate{cert}
	client := tls.Client(clientConn, config)
	assertEcho(t, client)
	_ = client.Close()
	wait(t, done)

	block, _ := pem.Decode(buf.Bytes())
	if block == nil {
		t.Fatalf("expected a pem block, but got %q", buf.String())
	}
	if !bytes.Equal(block.Bytes, cert.Certificate[0]) {
		t.Error("expected the client certificate to be printed")
	}
}

func Test_handleClient_no_tls(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	wait(t, handle(serverConn))
	assertClosed(t, clientConn)
}

func Test_handleClient_handshake_error(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	_ = clientConn.Close()
	wait(t, handle(tls.Server(serverConn, serverConfig(t))))
}

func Test_handleClient_write_error(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	failing := &failingConn{Conn: serverConn}
	done := handle(tls.Server(failing, serverConfig(t)))

	client := tls.Client(clientConn, clientConfig())
	assertEcho(t, client) // the handshake is completed and the server waits for new data

	failing.fail.Store(true)
	if _, err := client.Write([]byte("foo")); err != nil {
		t.Fatal(err)
	}
	wait(t, done)
}

// failingConn is a connection where writes can be turned into failures.
type failingConn struct {
	net.Conn

	fail atomic.Bool
}

func (c *failingConn) Write(b []byte) (int, error) {
	if c.fail.Load() {
		return 0, errors.New("write failed")
	}
	return c.Conn.Write(b)
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func newCert(t *testing.T) tls.Certificate {
	t.Helper()
	cert, err := selfsigned.New()
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func serverConfig(t *testing.T) *tls.Config {
	t.Helper()
	return &tls.Config{
		Certificates: []tls.Certificate{newCert(t)},
		ClientAuth:   tls.RequestClientCert,
	}
}

func clientConfig() *tls.Config {
	// #nosec G402 the server uses a self-signed certificate
	return &tls.Config{InsecureSkipVerify: true}
}

// handle runs handleClient in the background, the returned channel is closed when it is done.
func handle(conn net.Conn) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleClient(conn)
	}()
	return done
}

func wait(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatal("timeout")
	}
}

func assertEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	msg := []byte("hello")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, msg) {
		t.Errorf("expected echo %q, but got %q", msg, buf)
	}
}

func assertClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("expected connection to be closed, but got %v", err)
	}
}
