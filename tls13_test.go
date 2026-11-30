package cdt

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "cdt-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestBuildServerHelloShape(t *testing.T) {
	sid := bytes.Repeat([]byte{0x5a}, 32)
	pub := bytes.Repeat([]byte{0x11}, 32)
	b := buildServerHello(sid, pub, []uint16{tls13AES256, tls13AES128})

	if b[0] != tlsHsServerHello {
		t.Fatalf("not a ServerHello: %x", b[0])
	}
	if b[4] != 3 || b[5] != 3 {
		t.Fatalf("legacy version must be 0303, got %x", b[4:6])
	}
	if b[38] != 32 {
		t.Fatalf("session id echo len %d", b[38])
	}
	if !bytes.Equal(b[39:71], sid) {
		t.Fatal("session id must be echoed verbatim")
	}
	cipher := uint16(b[71])<<8 | uint16(b[72])
	if cipher != tls13AES256 {
		t.Fatalf("must prefer aes256 when offered, got 0x%04x", cipher)
	}
	if b[73] != 0 {
		t.Fatalf("compression must be 0, got %d", b[73])
	}
	extLen := int(b[74])<<8 | int(b[75])
	exts := b[76 : 76+extLen]
	if exts[0] != 0 || exts[1] != 51 {
		t.Fatalf("first extension must be key_share(51), got %x", exts[0:2])
	}
	if exts[40] != 0 || exts[41] != 43 {
		t.Fatalf("second extension must be supported_versions(43), got %x", exts[40:42])
	}
	if extLen != 48 {
		t.Fatalf("extension block must be 48 bytes, got %d", extLen)
	}
}

func TestBuildServerHelloCipherFallback(t *testing.T) {
	b := buildServerHello(nil, bytes.Repeat([]byte{1}, 32), []uint16{tls13AES128})
	cipher := uint16(b[71])<<8 | uint16(b[72])
	if cipher != tls13AES128 {
		t.Fatalf("must fall back to aes128, got 0x%04x", cipher)
	}
	if b[38] != 0 {
		t.Fatalf("empty session id must be echoed as 0, got %d", b[38])
	}
}

func TestHandshakeWithGoClient(t *testing.T) {
	cert := testCert(t)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	errCh := make(chan error, 1)
	go func() {
		head, err := ReadHello(c1)
		if err != nil {
			errCh <- err
			return
		}
		srv, err := HandshakeTLS13(c1, head, cert, []string{"h2", "http/1.1"})
		if err != nil {
			errCh <- err
			return
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(srv, buf); err != nil {
			errCh <- err
			return
		}
		if string(buf) != "ping" {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		if _, err := srv.Write([]byte("pong")); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	cli := tls.Client(c2, &tls.Config{
		ServerName:         "cdt-test",
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2"},
		MinVersion:         tls.VersionTLS13,
	})
	cli.SetDeadline(time.Now().Add(10 * time.Second))
	if err := cli.Handshake(); err != nil {
		t.Fatalf("go client handshake against our server failed: %v", err)
	}
	if got := cli.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("alpn = %q, want h2", got)
	}
	if _, err := cli.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(cli, buf); err != nil {
		t.Fatalf("read after handshake: %v", err)
	}
	if string(buf) != "pong" {
		t.Fatalf("got %q", buf)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server side: %v", err)
	}
}
