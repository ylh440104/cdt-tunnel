package cdt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"sync/atomic"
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
	// lanes counts the streams still open on c. Closing one lane on a
	// multi-stream connection only closes that stream; the underlying
	// connection is torn down once the last lane goes away.
	lanes *int32
}

func (q *quicConn) Read(p []byte) (int, error)  { return q.s.Read(p) }
func (q *quicConn) Write(p []byte) (int, error) { return q.s.Write(p) }

func (q *quicConn) Close() error {
	err := q.s.Close()
	if q.lanes == nil || atomic.AddInt32(q.lanes, -1) <= 0 {
		q.c.CloseWithError(0, "bye")
	}
	return err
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

// QUICListener accepts streams from any number of QUIC connections. A single
// connection can carry several streams, which is how one session gets multiple
// independent ordered lanes over one five-tuple: SCTP's useful property without
// needing an SCTP stack on the client.
type QUICListener struct {
	l  *quic.Listener
	ch chan Conn
}

func ListenQUIC(addr string, cert tls.Certificate, alpn string) (*QUICListener, error) {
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
	l, err := tr.Listen(cfg, quicConfig())
	if err != nil {
		return nil, err
	}
	ql := &QUICListener{l: l, ch: make(chan Conn, 64)}
	go ql.acceptLoop()
	return ql, nil
}

// acceptLoop takes connections and, for each one, keeps pulling streams so that
// a client may open more of them later to widen its session.
func (ql *QUICListener) acceptLoop() {
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		c, err := ql.l.Accept(ctx)
		cancel()
		if err != nil {
			return
		}
		go func(c quic.Connection) {
			for {
				sctx, scancel := context.WithTimeout(context.Background(), 10*time.Minute)
				s, serr := c.AcceptStream(sctx)
				scancel()
				if serr != nil {
					return
				}
				select {
				case ql.ch <- &quicConn{s: s, c: c}:
				default:
					s.Close()
				}
			}
		}(c)
	}
}

func (ql *QUICListener) Addr() net.Addr { return ql.l.Addr() }

func (ql *QUICListener) Close() error { return ql.l.Close() }

func AcceptQUIC(ql *QUICListener) (Conn, error) {
	c, ok := <-ql.ch
	if !ok {
		return nil, errors.New("cdt: quic listener closed")
	}
	return c, nil
}

// DialQUICMulti opens n streams on a single QUIC connection and returns them as
// separate Conns. Used as session paths, they give one five-tuple several
// independent ordered lanes, so a loss on one lane does not stall the others.
func DialQUICMulti(addr, sni, alpn string, n int, pin func([][]byte, [][]*x509.Certificate) error) ([]Conn, error) {
	if n < 1 {
		n = 1
	}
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
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := tr.Dial(ctx, uaddr, cfg, quicConfig())
	if err != nil {
		uc.Close()
		return nil, err
	}
	out := make([]Conn, 0, n)
	lanes := int32(n)
	for i := 0; i < n; i++ {
		s, serr := c.OpenStreamSync(ctx)
		if serr != nil {
			atomic.AddInt32(&lanes, -1)
			continue
		}
		out = append(out, &quicConn{s: s, c: c, lanes: &lanes})
	}
	if len(out) == 0 {
		c.CloseWithError(1, "no stream")
		return nil, errors.New("cdt: could not open a quic stream")
	}
	return out, nil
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
