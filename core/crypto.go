package cdt

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	hsHello = 5
	hsAck   = 6
)

var (
	errHandshake = errors.New("cdt: handshake failed")
	errAuthTag   = errors.New("cdt: handshake auth failed")
)

func hkdf(secret, salt, info []byte, n int) []byte {
	extract := hmac.New(sha256.New, salt)
	extract.Write(secret)
	prk := extract.Sum(nil)
	out := make([]byte, 0, n)
	var prev []byte
	for i := byte(1); len(out) < n; i++ {
		m := hmac.New(sha256.New, prk)
		m.Write(prev)
		m.Write(info)
		m.Write([]byte{i})
		prev = m.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

func hsMAC(secret, a, b []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("cdt-hs-v1"))
	m.Write(a)
	m.Write(b)
	return m.Sum(nil)
}

func writeRaw(c Conn, p []byte) error {
	_, err := c.Write(p)
	return err
}

func readRaw(c Conn, n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, err
	}
	return b, nil
}

// exchangeClient performs the keyed session handshake. The first flight is
// SecretID||ephemeral pubkey so the server can select the right secret in one
// shot, which is what makes zero-downtime rotation possible.
func exchangeClient(c Conn, set *SecretSet) (c2s, s2c []byte, err error) {
	secret, id := set.Current()
	if len(secret) == 0 {
		return nil, nil, errSecretEmpty
	}
	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pub := priv.PublicKey().Bytes()
	flight := make([]byte, 0, SecretIDLen+len(pub))
	flight = append(flight, id[:]...)
	flight = append(flight, pub...)
	if err := writeRaw(c, flight); err != nil {
		return nil, nil, err
	}
	resp, err := readRaw(c, 32+32)
	if err != nil {
		return nil, nil, err
	}
	serverPub := resp[:32]
	tag := resp[32:]
	want := hsMAC(secret, pub, serverPub)
	if !hmac.Equal(tag, want) {
		return nil, nil, errAuthTag
	}
	peer, err := curve.NewPublicKey(serverPub)
	if err != nil {
		return nil, nil, err
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	okm := hkdf(shared, secret, append(pub, serverPub...), 64)
	return okm[:32], okm[32:], nil
}

func exchangeServer(c Conn, set *SecretSet) (c2s, s2c []byte, err error) {
	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	head, err := readRaw(c, SecretIDLen)
	if err != nil {
		return nil, nil, err
	}
	var id [SecretIDLen]byte
	copy(id[:], head)
	secret, ok := set.Lookup(id)
	if !ok {
		// Unknown key id: refuse instead of guessing, so a stale client fails
		// fast and the byte stream stays in sync.
		return nil, nil, errAuthTag
	}
	clientPub, err := readRaw(c, 32)
	if err != nil {
		return nil, nil, err
	}
	peer, err := curve.NewPublicKey(clientPub)
	if err != nil {
		return nil, nil, err
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	pub := priv.PublicKey().Bytes()
	out := make([]byte, 0, 64)
	out = append(out, pub...)
	out = append(out, hsMAC(secret, clientPub, pub)...)
	if err := writeRaw(c, out); err != nil {
		return nil, nil, err
	}
	okm := hkdf(shared, secret, append(clientPub, pub...), 64)
	return okm[:32], okm[32:], nil
}

type codec struct {
	mu      sync.Mutex
	send    cipher
	recv    cipher
	sendCtr uint64
	recvCtr uint64
}

type cipher struct {
	aead interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
		NonceSize() int
	}
}

func newCodec(c2s, s2c []byte, client bool) (*codec, error) {
	sendKey, recvKey := s2c, c2s
	if client {
		sendKey, recvKey = c2s, s2c
	}
	sa, err := chacha20poly1305.New(sendKey)
	if err != nil {
		return nil, err
	}
	ra, err := chacha20poly1305.New(recvKey)
	if err != nil {
		return nil, err
	}
	return &codec{send: cipher{aead: sa}, recv: cipher{aead: ra}}, nil
}

func ctrNonce(n uint64) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b[4:], n)
	return b
}

func (c *codec) seal(p []byte) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := ctrNonce(c.sendCtr)
	c.sendCtr++
	return c.send.aead.Seal(nil, n, p, nil)
}

func (c *codec) open(p []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := ctrNonce(c.recvCtr)
	c.recvCtr++
	out, err := c.recv.aead.Open(nil, n, p, nil)
	if err != nil {
		return nil, err
	}
	return out, nil
}
