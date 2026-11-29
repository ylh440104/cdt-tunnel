package main

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"sync"
	"time"

	"cdt"
)

type splitAddr string

func (a splitAddr) Network() string { return "split" }
func (a splitAddr) String() string  { return string(a) }

type splitConn struct {
	down *cdt.Stream
	up   *cdt.Stream
	once sync.Once
}

func (s *splitConn) Read(p []byte) (int, error) {
	return s.down.Read(p)
}

func (s *splitConn) Write(p []byte) (int, error) {
	return s.up.Write(p)
}

func (s *splitConn) Close() error {
	s.once.Do(func() {
		s.up.Close()
		s.down.Close()
	})
	return nil
}

func (s *splitConn) LocalAddr() net.Addr              { return splitAddr("split") }
func (s *splitConn) RemoteAddr() net.Addr             { return splitAddr("split") }
func (s *splitConn) SetDeadline(time.Time) error      { return nil }
func (s *splitConn) SetReadDeadline(time.Time) error  { return nil }
func (s *splitConn) SetWriteDeadline(time.Time) error { return nil }

func newPairKey() string {
	var b [8]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (t *tunnel) openStream(payload string) (*cdt.Stream, error) {
	s, err := t.get()
	if err != nil {
		return nil, err
	}
	return s.OpenStream([]byte(payload))
}

func (t *tunnel) openConn(addr string) (io.ReadWriteCloser, error) {
	if t.up == nil {
		return t.openStream(addr)
	}
	key := newPairKey()
	down, err := t.openStream("d|" + key + "|" + addr)
	if err != nil {
		return nil, err
	}
	up, err := t.up.openStream("u|" + key)
	if err != nil {
		down.Close()
		return nil, err
	}
	return &splitConn{down: down, up: up}, nil
}

func (t *tunnel) upstreamOf() *tunnel {
	if t == nil {
		return nil
	}
	return t.up
}
