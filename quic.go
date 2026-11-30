package cdt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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

func ListenQUIC(addr string, cert tls.Certificate, alpn string) (*quic.Listener, error) {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{alpn},
	}
	return quic.ListenAddr(addr, cfg, quicConfig())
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
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	c, err := quic.DialAddr(ctx, addr, cfg, quicConfig())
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
