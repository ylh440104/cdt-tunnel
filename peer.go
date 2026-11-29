package cdt

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

var (
	PeerAddr   string
	PeerSecret []byte
)

func peerSig(secret []byte, key string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(key))
	return hex.EncodeToString(m.Sum(nil))[:32]
}

func ServeRelay(ln net.Listener, secret []byte) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go handleRelayLink(c, secret)
	}
}

func handleRelayLink(c net.Conn, secret []byte) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	key, sig, ok := strings.Cut(strings.TrimSpace(line), " ")
	if !ok || !hmac.Equal([]byte(peerSig(secret, key)), []byte(sig)) {
		return
	}
	e := pairFor(key)
	c.SetReadDeadline(time.Time{})
	select {
	case <-e.ready:
	case <-time.After(10 * time.Second):
		dropPair(key, e)
		return
	}
	e.mu.Lock()
	conn := e.conn
	e.mu.Unlock()
	if conn == nil {
		dropPair(key, e)
		return
	}
	if _, err := io.WriteString(c, "OK\n"); err != nil {
		return
	}
	io.Copy(conn, br)
	e.close()
	dropPair(key, e)
}

func relayUpPeer(st *Stream, key string) {
	c, err := net.DialTimeout("tcp", PeerAddr, 5*time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	if _, err := fmt.Fprintf(c, "%s %s\n", key, peerSig(PeerSecret, key)); err != nil {
		return
	}
	br := bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(strings.TrimSpace(line), "OK") {
		return
	}
	c.SetReadDeadline(time.Time{})
	io.Copy(c, st)
}
