package server

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"os"

	"github.com/bakito/cert-fetcher/cert/selfsigned"
)

var out io.Writer = os.Stdout // modified during testing

// Serve listens on the given port and prints the presented client certificates.
func Serve(port int) error {
	cert, err := selfsigned.New()
	if err != nil {
		return fmt.Errorf("server: loadkeys: %w", err)
	}

	// #nosec G402
	config := tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequestClientCert,
	}
	service := fmt.Sprintf("0.0.0.0:%d", port)
	listener, err := tls.Listen("tcp", service, &config)
	if err != nil {
		return fmt.Errorf("server: listen: %w", err)
	}
	log.Printf("server: listening on port %d", port)
	acceptClients(listener)
	return nil
}

// acceptClients accepts connections until the listener is closed.
func acceptClients(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("server: accept: %v", err)
			break
		}
		log.Printf("server: accepted from %s", conn.RemoteAddr())
		go handleClient(conn)
	}
}

func handleClient(conn net.Conn) {
	defer conn.Close()
	tlscon, ok := conn.(*tls.Conn)
	if ok {
		log.Print("server: conn: type assert to TLS succeedded")
		err := tlscon.HandshakeContext(context.Background())
		if err != nil {
			log.Printf("server: handshake failed: %v", err)
			return
		}

		log.Print("server: conn: Handshake completed")

		state := tlscon.ConnectionState()
		log.Println("Server: client public key is:")
		for _, v := range state.PeerCertificates {
			_, _ = fmt.Fprintln(out, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: v.Raw})))
		}
		buf := make([]byte, 512)
		for {
			log.Print("server: conn: waiting")
			n, err := conn.Read(buf)
			if err != nil {
				log.Printf("server: conn: read: %v", err)
				break
			}
			log.Printf("server: conn: echo %q\n", string(buf[:n]))
			n, err = conn.Write(buf[:n])
			log.Printf("server: conn: wrote %d bytes", n)
			if err != nil {
				log.Printf("server: write: %s", err)
				break
			}
		}
	}
	log.Println("server: conn: closed")
}
