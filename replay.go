package cdt

import (
	"sync"
	"time"
)

type replayGuard struct {
	mu   sync.Mutex
	seen map[string]time.Time
	ttl  time.Duration
}

func newGuard(ttl time.Duration) *replayGuard {
	return &replayGuard{seen: make(map[string]time.Time), ttl: ttl}
}

func (g *replayGuard) firstUse(key string) bool {
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, t := range g.seen {
		if now.Sub(t) > g.ttl {
			delete(g.seen, k)
		}
	}
	if _, ok := g.seen[key]; ok {
		return false
	}
	g.seen[key] = now
	return true
}

var (
	sidGuard = newGuard(150 * time.Second)
	tokGuard = newGuard(330 * time.Second)
)

func CheckAndMarkSID(secret []byte, sni string, sid []byte, ip string) bool {
	if !CheckSID(secret, sni, sid) {
		return false
	}
	return sidGuard.firstUse(string(sid) + "|" + ip)
}

func CheckAndMarkToken(secret []byte, tok, ip string) bool {
	if !CheckToken(secret, tok) {
		return false
	}
	return tokGuard.firstUse(tok + "|" + ip)
}

func exchange(c Conn, secret []byte, client bool) ([]byte, []byte, error) {
	if client {
		return exchangeClient(c, secret)
	}
	return exchangeServer(c, secret)
}
