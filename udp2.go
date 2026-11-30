package cdt

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

var u2statsOn = os.Getenv("CDT_U2STATS") != ""

const (
	u2Data     = 1
	u2Ack      = 2
	u2Hello    = 3
	u2HelloAck = 4
	u2Hdr      = 21
	u2Seg      = 1316
	u2Win      = 1024
)

type u2seg struct {
	seq   uint32
	data  []byte
	first time.Time
	sent  time.Time
	tries int
}

type u2conn struct {
	c      *net.UDPConn
	remote *net.UDPAddr
	id     uint32

	mu      sync.Mutex
	out     []byte
	outOff  int
	waiting map[uint32]*u2seg
	nextSeq uint32
	tokens  float64
	rate    float64
	maxRate float64
	srtt    time.Duration
	rttvar  time.Duration
	dupAck  uint32
	lastAck uint32
	hiSack  uint32
	acked   int64
	lost    int64
	recvSeg int64

	rcvMu   sync.Mutex
	rcvNext uint32
	rbuf    map[uint32][]byte

	own    bool
	pend   [][]byte
	pendMu sync.Mutex
	sig    chan struct{}
	left   []byte
	closed chan struct{}
	once   sync.Once
	rdl    time.Time
}

func u2hdr(b []byte, typ byte, id, seq, ack uint32, bits uint64, n int) {
	b[0] = typ
	binary.BigEndian.PutUint32(b[1:], id)
	binary.BigEndian.PutUint32(b[5:], seq)
	binary.BigEndian.PutUint32(b[9:], ack)
	binary.BigEndian.PutUint64(b[13:], bits)
}

type u2Listener struct {
	c    *net.UDPConn
	rate float64
	ch   chan *u2conn
}

func ListenUDP2(addr string, mbps float64) (*u2Listener, error) {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", a)
	if err != nil {
		return nil, err
	}
	c.SetReadBuffer(4 << 20)
	c.SetWriteBuffer(4 << 20)
	l := &u2Listener{c: c, rate: mbps, ch: make(chan *u2conn, 16)}
	go l.loop()
	return l, nil
}

func (l *u2Listener) Addr() net.Addr { return l.c.LocalAddr() }

func (l *u2Listener) Accept() (Conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, errors.New("listener closed")
	}
	return c, nil
}

func (l *u2Listener) Close() error { return l.c.Close() }

func (l *u2Listener) loop() {
	buf := make([]byte, u2Seg+u2Hdr+64)
	conns := map[uint32]*u2conn{}
	for {
		n, addr, err := l.c.ReadFromUDP(buf)
		if err != nil {
			time.Sleep(2 * time.Millisecond)
			continue
		}
		if n < u2Hdr {
			continue
		}
		typ := buf[0]
		id := binary.BigEndian.Uint32(buf[1:])
		if typ == u2Hello {
			if oldc, ok := conns[id]; ok {
				oldc.once.Do(func() { close(oldc.closed) })
				delete(conns, id)
			}
			if _, ok := conns[id]; !ok {
				nc := &u2conn{
					c: l.c, remote: addr, id: id,
					waiting: map[uint32]*u2seg{}, rbuf: map[uint32][]byte{}, nextSeq: 1,
					sig: make(chan struct{}, 1), closed: make(chan struct{}),
					rate: l.rate * 1e6 / 8, maxRate: 256e6 / 8,
					srtt: 100 * time.Millisecond, rttvar: 50 * time.Millisecond,
				}
				conns[id] = nc
				go nc.pump()
				go nc.watchStats()
				select {
				case l.ch <- nc:
				default:
				}
				ack := make([]byte, u2Hdr)
				u2hdr(ack, u2HelloAck, id, 0, 0, 0, 0)
				l.c.WriteToUDP(ack, addr)
			}
			continue
		}
		if nc, ok := conns[id]; ok {
			nc.feed(typ, buf[:n])
		}
	}
}

func DialUDP2(addr string, mbps float64) (Conn, error) {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.DialUDP("udp", nil, a)
	if err != nil {
		return nil, err
	}
	c.SetReadBuffer(4 << 20)
	c.SetWriteBuffer(4 << 20)
	id := rand.Uint32()
	if id == 0 {
		id = 1
	}
	nc := &u2conn{
		c: c, remote: a, id: id,
		waiting: map[uint32]*u2seg{}, rbuf: map[uint32][]byte{}, nextSeq: 1,
		sig: make(chan struct{}, 1), closed: make(chan struct{}),
		rate: mbps * 1e6 / 8, maxRate: 256e6 / 8,
		srtt: 100 * time.Millisecond, rttvar: 50 * time.Millisecond, own: true,
	}
	h := make([]byte, u2Hdr)
	u2hdr(h, u2Hello, id, 0, 0, 0, 0)
	for i := 0; i < 10; i++ {
		c.Write(h)
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		b := make([]byte, 64)
		n, err := c.Read(b)
		if err == nil && n >= u2Hdr && b[0] == u2HelloAck {
			c.SetReadDeadline(time.Time{})
			nc.setup()
			go nc.pump()
			go nc.watchStats()
			return nc, nil
		}
	}
	c.Close()
	return nil, errors.New("udp2 handshake failed")
}

func (u *u2conn) setup() {
	u.maxRate = u.rate * 8
}

func (u *u2conn) watchStats() {
	if !u2statsOn {
		return
	}
	for {
		select {
		case <-u.closed:
			return
		case <-time.After(5 * time.Second):
			u.rcvMu.Lock()
			rn, rb := u.rcvNext, len(u.rbuf)
			u.rcvMu.Unlock()
			u.pendMu.Lock()
			pn := len(u.pend)
			u.pendMu.Unlock()
			u.mu.Lock()
			hi := u.hiSack
			u.mu.Unlock()
			log.Printf("u2cli recv=%d hi=%d rcvNext=%d rbuf=%d pend=%d", atomic.LoadInt64(&u.recvSeg), hi, rn, rb, pn)
		}
	}
}

func (u *u2conn) pump() {
	rbuf := make([]byte, u2Seg+u2Hdr+64)
	if u.own {
		go func() {
			for {
				n, err := u.c.Read(rbuf)
				if err != nil {
					select {
					case <-u.closed:
					default:
						u.Close()
					}
					return
				}
				if n >= u2Hdr {
					u.feed(rbuf[0], rbuf[:n])
				}
			}
		}()
	}

	tk := time.NewTicker(500 * time.Microsecond)
	rt := time.NewTicker(20 * time.Millisecond)
	pr := time.NewTicker(500 * time.Millisecond)
	st := time.NewTicker(5 * time.Second)
	defer tk.Stop()
	defer rt.Stop()
	defer pr.Stop()
	defer st.Stop()
	last := time.Now()
	var segs [u2Seg + u2Hdr]byte
	for {
		select {
		case <-u.closed:
			return
		case <-tk.C:
			now := time.Now()
			dt := now.Sub(last).Seconds()
			last = now
			u.mu.Lock()
			if u.rate > 0 {
				u.tokens += u.rate * dt
				if u.tokens > u.rate*0.05 {
					u.tokens = u.rate * 0.05
				}
			}
			for len(u.waiting) < u2Win && len(u.out)-u.outOff > 0 && u.tokens >= float64(u2Seg) {
				n := len(u.out) - u.outOff
				if n > u2Seg {
					n = u2Seg
				}
				seq := u.nextSeq
				u.nextSeq++
				data := append([]byte(nil), u.out[u.outOff:u.outOff+n]...)
				u.outOff += n
				if u.outOff > 1<<20 && u.outOff*2 > len(u.out) {
					u.out = append([]byte(nil), u.out[u.outOff:]...)
					u.outOff = 0
				}
				u.waiting[seq] = &u2seg{seq: seq, data: data, sent: now, first: now}
				u.tokens -= float64(n + u2Hdr)
				u.mu.Unlock()
				u2hdr(segs[:], u2Data, u.id, seq, u.rcvAck(), u.rcvBits(), n)
				copy(segs[u2Hdr:], data)
				u.send(segs[:u2Hdr+n])
				u.mu.Lock()
			}
			u.mu.Unlock()
		case <-rt.C:
			now := time.Now()
			u.mu.Lock()
			rto := u.srtt + 4*u.rttvar
			if rto > 400*time.Millisecond {
				rto = 400 * time.Millisecond
			}
			if rto < 60*time.Millisecond {
				rto = 60 * time.Millisecond
			}
			if rto < 30*time.Millisecond {
				rto = 30 * time.Millisecond
			}
			if rto > time.Second {
				rto = time.Second
			}
			budget := 8
			if u.hiSack > u.lastAck {
				for sq := u.lastAck + 1; sq <= u.hiSack && budget > 0; sq++ {
					s, ok := u.waiting[sq]
					if !ok {
						continue
					}
					s.tries++
					s.sent = now
					u.lost++
					u2hdr(segs[:], u2Data, u.id, s.seq, u.rcvAck(), u.rcvBits(), len(s.data))
					copy(segs[u2Hdr:], s.data)
					u.send(segs[:u2Hdr+len(s.data)])
					budget--
				}
			}
			for _, s := range u.waiting {
				if budget <= 0 {
					break
				}
				if now.Sub(s.sent) > rto {
					s.tries++
					s.sent = now
					u.lost++
					u2hdr(segs[:], u2Data, u.id, s.seq, u.rcvAck(), u.rcvBits(), len(s.data))
					copy(segs[u2Hdr:], s.data)
					u.send(segs[:u2Hdr+len(s.data)])
					budget--
				}
			}
			u.mu.Unlock()
		case <-st.C:
			if u2statsOn {
				u.mu.Lock()
				log.Printf("u2stats inflight=%d tokens=%.0f srtt=%v acked=%d lost=%d dup=%d hi=%d rate=%.0f queued=%d recv=%d",
					len(u.waiting), u.tokens, u.srtt, u.acked, u.lost, u.dupAck, u.hiSack, u.rate, len(u.out)-u.outOff, atomic.LoadInt64(&u.recvSeg))
				u.mu.Unlock()
			}
		case <-pr.C:
			u.mu.Lock()
			u.acked = 0
			u.lost = 0
			u.mu.Unlock()
		}
	}
}

func (u *u2conn) send(b []byte) {
	if u.own {
		u.c.Write(b)
		return
	}
	u.c.WriteToUDP(b, u.remote)
}

func (u *u2conn) rcvAck() uint32 {
	u.rcvMu.Lock()
	defer u.rcvMu.Unlock()
	if u.rcvNext == 0 {
		return 0
	}
	return u.rcvNext - 1
}

func (u *u2conn) rcvBits() uint64 {
	u.rcvMu.Lock()
	defer u.rcvMu.Unlock()
	var bits uint64
	for i := uint32(0); i < 64; i++ {
		if _, ok := u.rbuf[u.rcvNext+i]; ok {
			bits |= 1 << i
		}
	}
	return bits
}

func (u *u2conn) feed(typ byte, b []byte) {
	if u2statsOn {
		atomic.AddInt64(&u.recvSeg, 1)
	}

	if typ == u2Hello || typ == u2HelloAck {
		return
	}
	seq := binary.BigEndian.Uint32(b[5:])
	if typ == u2Ack {
		u.onAck(seq, binary.BigEndian.Uint64(b[13:]))
		return
	}
	ack := binary.BigEndian.Uint32(b[9:])
	bits := binary.BigEndian.Uint64(b[13:])
	u.onAck(ack, bits)

	u.rcvMu.Lock()
	if u.rcvNext == 0 {
		u.rcvNext = 1
	}
	if seq < u.rcvNext {
		u.rcvMu.Unlock()
		return
	}
	if _, dup := u.rbuf[seq]; dup {
		u.rcvMu.Unlock()
		return
	}
	u.rbuf[seq] = append([]byte(nil), b[u2Hdr:]...)
	var flush [][]byte
	for {
		d, ok := u.rbuf[u.rcvNext]
		if !ok {
			break
		}
		delete(u.rbuf, u.rcvNext)
		u.rcvNext++
		flush = append(flush, d)
	}
	u.rcvMu.Unlock()
	for _, d := range flush {
		u.push(d)
	}
	ab := make([]byte, u2Hdr)
	u2hdr(ab, u2Ack, u.id, u.rcvAck(), 0, u.rcvBits(), 0)
	u.send(ab)
}

func (u *u2conn) onAck(ack uint32, bits uint64) {
	u.mu.Lock()
	if u2statsOn && u.dupAck < 20 {
		var mn, mx uint32
		first := true
		for k := range u.waiting {
			if first {
				mn, mx, first = k, k, false
				continue
			}
			if k < mn {
				mn = k
			}
			if k > mx {
				mx = k
			}
		}
		log.Printf("u2ack got=%d bits=%x n=%d min=%d max=%d lastAck=%d", ack, bits, len(u.waiting), mn, mx, u.lastAck)
	}
	cumDel := 0
	var sample time.Duration
	hasSample := false
	for seq := range u.waiting {
		if seq <= ack {
			if sg := u.waiting[seq]; sg != nil && sg.tries == 0 && !hasSample {
				sample = time.Since(sg.first)
				hasSample = true
			}
			delete(u.waiting, seq)
			cumDel++
		}
	}
	if hasSample {
		u.sampleRTT(sample)
	}
	u.acked += int64(cumDel)
	if cumDel > 0 && ack > u.lastAck {
		u.lastAck = ack
	}
	hi := ack
	for i := uint(0); i < 64; i++ {
		if bits&(1<<i) == 0 {
			continue
		}
		sq := ack + 1 + uint32(i)
		if sq > hi {
			hi = sq
		}
		if s, ok := u.waiting[sq]; ok {
			if s.tries == 0 {
				u.sampleRTT(time.Since(s.first))
			}
			delete(u.waiting, sq)
			u.acked++
		}
	}
	if hi > u.hiSack {
		u.hiSack = hi
	}
	// sackGapRepair: resend segments the peer is missing, within one RTT
	if ack > 0 && u.hiSack > ack {
		budget := 8
		segs := make([]byte, u2Seg+u2Hdr)
		for i := uint(0); i < 64 && budget > 0; i++ {
			if bits&(1<<i) != 0 {
				continue
			}
			sq := ack + 1 + uint32(i)
			if sq > u.hiSack {
				break
			}
			sg, ok := u.waiting[sq]
			if !ok || sg.tries > 8 {
				continue
			}
			sg.tries++
			sg.sent = time.Now()
			u2hdr(segs, u2Data, u.id, sg.seq, u.rcvAck(), u.rcvBits(), len(sg.data))
			copy(segs[u2Hdr:], sg.data)
			u.send(segs[:u2Hdr+len(sg.data)])
			budget--
		}
	}
	if ack == u.lastAck && u.hiSack > ack {
		u.dupAck++
	} else if ack > u.lastAck {
		u.lastAck = ack
		u.dupAck = 0
	}
	if u.dupAck >= 3 && u.hiSack > ack {
		for sq := ack + 1; sq <= u.hiSack; sq++ {
			s, ok := u.waiting[sq]
			if !ok {
				continue
			}
			s.tries++
			s.sent = time.Now()
			u.lost++
			b := make([]byte, u2Hdr+len(s.data))
			u2hdr(b, u2Data, u.id, s.seq, u.rcvAck(), u.rcvBits(), len(s.data))
			copy(b[u2Hdr:], s.data)
			u.send(b)
			break
		}
		u.dupAck = 0
	}
	u.mu.Unlock()
}

func (u *u2conn) sampleRTT(r time.Duration) {
	if r <= 0 {
		return
	}
	d := u.srtt - r
	if d < 0 {
		d = -d
	}
	u.rttvar = u.rttvar*3/4 + d/4
	u.srtt = u.srtt*7/8 + r/8
}

func (u *u2conn) Stats() string {
	u.mu.Lock()
	sent, wait, queued, acked, lost, rate := u.nextSeq, len(u.waiting), len(u.out)-u.outOff, u.acked, u.lost, u.rate
	u.mu.Unlock()
	u.rcvMu.Lock()
	next, buf := u.rcvNext, len(u.rbuf)
	u.rcvMu.Unlock()
	return fmt.Sprintf("sent=%d wait=%d queued=%d acked=%d lost=%d rate=%.0fB/s rcvNext=%d rbuf=%d", sent, wait, queued, acked, lost, rate, next, buf)
}

func (u *u2conn) push(d []byte) {
	u.pendMu.Lock()
	u.pend = append(u.pend, d)
	u.pendMu.Unlock()
	select {
	case u.sig <- struct{}{}:
	default:
	}
}

func (u *u2conn) pop() ([]byte, bool) {
	u.pendMu.Lock()
	defer u.pendMu.Unlock()
	if len(u.pend) == 0 {
		return nil, false
	}
	d := u.pend[0]
	u.pend = u.pend[1:]
	return d, true
}

func (u *u2conn) Read(p []byte) (int, error) {
	if len(u.left) > 0 {
		n := copy(p, u.left)
		u.left = u.left[n:]
		return n, nil
	}
	var timeout <-chan time.Time
	if !u.rdl.IsZero() {
		d := time.Until(u.rdl)
		if d <= 0 {
			return 0, errors.New("timeout")
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timeout = t.C
	}
	for {
		if d, ok := u.pop(); ok {
			n := copy(p, d)
			if n < len(d) {
				u.left = d[n:]
			}
			return n, nil
		}
		select {
		case <-u.sig:
		case <-timeout:
			return 0, errors.New("timeout")
		case <-u.closed:
			return 0, errors.New("closed")
		}
	}
}

func (u *u2conn) Write(p []byte) (int, error) {
	u.mu.Lock()
	u.out = append(u.out, p...)
	u.mu.Unlock()
	return len(p), nil
}

func (u *u2conn) SetReadDeadline(t time.Time) error {
	u.rdl = t
	return nil
}

func (u *u2conn) Ping() error { return nil }

func (u *u2conn) Close() error {
	u.once.Do(func() {
		close(u.closed)
		u.c.Close()
	})
	return nil
}
