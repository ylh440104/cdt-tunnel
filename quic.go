package cdt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"time"

	quic "github.com/quic-go/quic-go"
)

func init() {
	if os.Getenv("CDT_BRUTAL") == "" {
		os.Setenv("CDT_BRUTAL", "1")
	}
}

type quicConn struct {
	s quic.Stream
	c quic.Connection
}

func (q *quicConn) Read(p []byte) (int, error)  { return q.s.Read(p) }
func (q *quicConn) Write(p []byte) (int, error) { return q.s.Write(p) }

func (q *quicConn) Close() error {
	q.c.CloseWithError(0, "bye")
	return q.s.Close()
}

func (q *quicConn) SetReadDeadline(t time.Time) error {
	return q.s.SetReadDeadline(t)
}

func (q *quicConn) Ping() error {
	return nil
}

// ProbeQUIC reports whether a QUIC handshake with the server completes within
// the timeout. It opens one connection, verifies the certificate through the
// pin hook, then closes it, so auto mode can rank transports by what actually
// works on this network instead of guessing.
func ProbeQUIC(addr, sni string, timeout time.Duration, pin func([][]byte, [][]*x509.Certificate) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cfg := &tls.Config{
		ServerName:            sni,
		MinVersion:            tls.VersionTLS13,
		NextProtos:            []string{ALPNH3},
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: pin,
	}
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	uc, err := quicUDPConn(nil)
	if err != nil {
		return err
	}
	defer uc.Close()
	tr := &quic.Transport{Conn: uc}
	defer tr.Close()
	conn, err := tr.Dial(ctx, uaddr, cfg, quicConfig())
	if err != nil {
		return err
	}
	conn.CloseWithError(0, "probe")
	return nil
}

func quicConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:                 5 * time.Minute,
		KeepAlivePeriod:                25 * time.Second,
		InitialStreamReceiveWindow:     8 << 20,
		MaxStreamReceiveWindow:         64 << 20,
		InitialConnectionReceiveWindow: 16 << 20,
		MaxConnectionReceiveWindow:     128 << 20,
		EnableDatagrams:                false,
		DisablePathMTUDiscovery:        false,
		MaxIncomingStreams:             64,
	}
}

func quicUDPConn(addr *net.UDPAddr) (*net.UDPConn, error) {
	c, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}
	c.SetReadBuffer(8 << 20)
	c.SetWriteBuffer(8 << 20)
	return c, nil
}

func ListenQUIC(addr string, cert tls.Certificate, alpn string) (*quic.Listener, error) {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{alpn},
	}
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := quicUDPConn(uaddr)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: c}
	return tr.Listen(cfg, quicConfig())
}

func AcceptQUIC(l *quic.Listener) (Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := l.Accept(ctx)
	if err != nil {
		return nil, err
	}
	sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer scancel()
	s, err := c.AcceptStream(sctx)
	if err != nil {
		c.CloseWithError(1, "no stream")
		return nil, err
	}
	return &quicConn{s: s, c: c}, nil
}

func DialQUIC(addr, sni, alpn string, pin func([][]byte, [][]*x509.Certificate) error) (Conn, error) {
	cfg := &tls.Config{
		ServerName:            sni,
		MinVersion:            tls.VersionTLS13,
		NextProtos:            []string{alpn},
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: pin,
	}
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	uc, err := quicUDPConn(nil)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: uc}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	c, err := tr.Dial(ctx, uaddr, cfg, quicConfig())
	if err != nil {
		return nil, err
	}
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		c.CloseWithError(1, "no stream")
		return nil, err
	}
	return &quicConn{s: s, c: c}, nil
}
