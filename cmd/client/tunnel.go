package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"

	"cdt"
)

func (t *tunnel) dial(server string) (*cdt.Session, error) {
	cfg := t.cfg
	rawServer := server
	if cfg.hopFrom > 0 && cfg.hopTo >= cfg.hopFrom {
		if h, _, err := net.SplitHostPort(server); err == nil {
			port := cfg.hopFrom + mrand.IntN(cfg.hopTo-cfg.hopFrom+1)
			server = net.JoinHostPort(h, strconv.Itoa(port))
		}
	}
	if cfg.dialJitter > 0 {
		time.Sleep(time.Duration(mrand.IntN(cfg.dialJitter)) * time.Millisecond)
	}
	trans := cfg.transport
	if trans == "auto" {
		trans = t.resolveTransport(server)
	}
	if trans == "udp2" {
		mbps := 50.0
		_ = cfg.rate
		// For UDP the hop range becomes a destination port pool: every packet
		// picks a port, which defeats single-port blocking and spreads the flow
		// across port numbers instead of pinning one per connection.
		var ports []int
		if cfg.hopFrom > 0 && cfg.hopTo >= cfg.hopFrom {
			for p := cfg.hopFrom; p <= cfg.hopTo; p++ {
				ports = append(ports, p)
			}
		}
		uaddr := rawServer
		if len(ports) == 0 {
			uaddr = server
		}
		c, uerr := cdt.DialUDP2Hop(uaddr, cfg.secret, mbps, ports)
		if uerr != nil {
			return nil, uerr
		}
		sess, serr := cdt.NewSession(c, &cdt.Shaper{PadMin: cfg.padMin, PadMax: cfg.padMax, JitterMs: cfg.jitter, Profile: cfg.profile, Rate: cfg.rate, Modulate: cfg.rateMod}, []byte(cfg.secret), true)
		if serr != nil {
			return nil, serr
		}
		if cfg.budget > 0 {
			sess.SetBudget(cfg.budget)
		}
		if cfg.maxAge > 0 {
			sess.SetMaxAge(time.Duration(cfg.maxAge) * time.Second)
		}
		return sess, nil
	}
	if trans == "quic" {
		// QUIC may listen on its own address; the TCP endpoint is used for the
		// TLS-based transports, so auto mode needs this override.
		qaddr := server
		if cfg.quicServer != "" {
			qaddr = cfg.quicServer
		}
		host := qaddr
		if h, _, e := net.SplitHostPort(qaddr); e == nil {
			host = h
		}
		qsni := cfg.sni
		if len(cfg.sniPool) > 0 {
			qsni = t.pickSNI()
		} else if qsni == "" {
			qsni = host
		}
		c, qerr := cdt.DialQUIC(qaddr, qsni, cdt.ALPNH3, loadPin(cfg.pin, cfg.tofu).verify)
		if qerr != nil {
			return nil, qerr
		}
		sess, serr := cdt.NewSession(c, &cdt.Shaper{PadMin: cfg.padMin, PadMax: cfg.padMax, JitterMs: cfg.jitter, Profile: cfg.profile, Rate: cfg.rate, Modulate: cfg.rateMod}, []byte(cfg.secret), true)
		if serr != nil {
			return nil, serr
		}
		if cfg.budget > 0 {
			sess.SetBudget(cfg.budget)
		}
		if cfg.maxAge > 0 {
			sess.SetMaxAge(time.Duration(cfg.maxAge) * time.Second)
		}
		return sess, nil
	}
	network := "tcp"
	if cfg.family == "4" {
		network = "tcp4"
	} else if cfg.family == "6" {
		network = "tcp6"
	}
	to := cfg.dialTO
	if to <= 0 {
		to = 5 * time.Second
	}
	d := &net.Dialer{Timeout: to}
	raw, err := d.Dial(network, server)
	if err != nil {
		return nil, err
	}
	// A larger receive buffer raises the advertised window, which is what lets
	// BBR fill a long fat path. Without it the kernel window caps throughput
	// below what the link could carry.
	if tc, ok := raw.(*net.TCPConn); ok {
		tc.SetReadBuffer(4 << 20)
		tc.SetWriteBuffer(1 << 20)
	}
	host := server
	if h, _, err := net.SplitHostPort(server); err == nil {
		host = h
	}
	sni := cfg.sni
	if len(cfg.sniPool) > 0 {
		sni = t.pickSNI()
	} else if sni == "" {
		sni = host
	}
	protos := []string{"h2", "http/1.1"}
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		raw.Close()
		return nil, err
	}
	for i := range spec.Extensions {
		if a, ok := spec.Extensions[i].(*utls.ALPNExtension); ok {
			a.AlpnProtocols = protos
		}
	}
	var hs net.Conn = raw
	if cfg.sniSplit > 0 {
		hs = &sniSplitConn{Conn: raw, splitAt: cfg.sniSplit, disorder: cfg.sniDisord, delay: cfg.sniDelay}
	}
	ucfg := &utls.Config{
		ServerName:            sni,
		NextProtos:            protos,
		InsecureSkipVerify:    !cfg.cdn,
		VerifyPeerCertificate: verifyHook(cfg),
		// The Chrome spec we replay has no pre_shared_key extension, so utls
		// cannot attach a cached ticket during a repeat handshake and panics
		// instead of degrading. Skip resumption in that case rather than crash
		// the whole client on the second connection.
		PreferSkipResumptionOnNilExtension: true,
	}
	// A session cache is attached so that repeat handshakes may resume when the
	// spec carries a pre-shared key extension. The Chrome preset below does not,
	// so in practice resumption is skipped (see the flag above); the cache is
	// kept for specs that do include one.
	if t.tlsCache != nil {
		ucfg.ClientSessionCache = t.tlsCache.For(cfg.echConfig, sni)
	}
	if cfg.echConfig != "" {
		list, derr := base64.StdEncoding.DecodeString(cfg.echConfig)
		if derr != nil {
			raw.Close()
			return nil, fmt.Errorf("cdt: bad -ech-config: %w", derr)
		}
		ucfg.EncryptedClientHelloConfigList = list
	}
	uc := utls.UClient(hs, ucfg, utls.HelloCustom)
	if err := uc.ApplyPreset(&spec); err != nil {
		raw.Close()
		return nil, err
	}
	if err := uc.BuildHandshakeState(); err != nil {
		raw.Close()
		return nil, err
	}
	sidName := sni
	if len(ucfg.EncryptedClientHelloConfigList) > 0 {
		if cfgBytes, cerr := cdt.ECHConfigFromList(ucfg.EncryptedClientHelloConfigList); cerr == nil {
			if outer, _, _, perr := cdt.ParseECHConfig(cfgBytes); perr == nil && outer != "" {
				sidName = outer
			}
		}
	}
	uc.HandshakeState.Hello.SessionId = cdt.MakeSIDSet(cfg.secretSet, sidName)
	if err := uc.MarshalClientHello(); err != nil {
		raw.Close()
		return nil, err
	}
	raw.SetDeadline(time.Now().Add(15 * time.Second))
	if err := uc.Handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	raw.SetDeadline(time.Time{})
	var tr cdt.Conn
	if trans == "flv" || trans == "h2" {
		target := cfg.flvPath + "?token=" + url.QueryEscape(cdt.MakeTokenSet(cfg.secretSet))
		var c cdt.Conn
		if trans == "h2" {
			c, err = cdt.DialH2(uc, sni, target)
		} else {
			c, err = cdt.DialFLV(uc, sni, target)
		}
		if err != nil {
			uc.Close()
			return nil, err
		}
		tr = c
	} else {
		ws, err := cdt.DialWS(uc, sni, cfg.path, cdt.MakeTokenSet(cfg.secretSet))
		if err != nil {
			uc.Close()
			return nil, err
		}
		tr = cdt.NewWSStream(ws)
	}
	sess, err := cdt.NewSessionSet(tr, &cdt.Shaper{
		PadMin:   cfg.padMin,
		PadMax:   cfg.padMax,
		JitterMs: cfg.jitter,
		Profile:  cfg.profile,
		Rate:     cfg.rate,
		Modulate: cfg.rateMod,
	}, cfg.secretSet, true)
	if err != nil {
		return nil, err
	}
	if cfg.budget > 0 {
		sess.SetBudget(cfg.budget)
	}
	if cfg.maxAge > 0 {
		sess.SetMaxAge(time.Duration(cfg.maxAge) * time.Second)
	}
	return sess, nil
}

type pinStore struct {
	mu   sync.Mutex
	pin  string
	path string
}

// normalizePin accepts the forms openssl and browser UIs print: upper or lower
// case, with or without colons and surrounding spaces.
func normalizePin(s string) string {
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	return strings.ToLower(strings.TrimSpace(s))
}

func loadPin(pin, path string) *pinStore {
	p := &pinStore{pin: normalizePin(pin), path: path}
	if p.pin == "" && path != "" {
		if b, err := os.ReadFile(path); err == nil {
			p.pin = normalizePin(string(b))
		}
	}
	return p
}

func (p *pinStore) verify(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	if len(rawCerts) == 0 {
		return errors.New("cdt: no peer certificate")
	}
	sum := sha256.Sum256(rawCerts[0])
	got := hex.EncodeToString(sum[:])
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pin == "" {
		if p.path == "" {
			return errors.New("cdt: -pin or -tofu is required")
		}
		if err := os.WriteFile(p.path, []byte(got+"\n"), 0600); err != nil {
			return err
		}
		p.pin = got
		return nil
	}
	if got != p.pin {
		return errors.New("cdt: pin mismatch")
	}
	return nil
}
func verifyHook(cfg config) func([][]byte, [][]*x509.Certificate) error {
	if cfg.cdn {
		return nil
	}
	return loadPin(cfg.pin, cfg.tofu).verify
}
