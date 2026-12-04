package cdt

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	initWindow  = 4 * 1024 * 1024
	creditStep  = 64 * 1024
	maxChunk    = 64 * 1024
	maxBuffer   = 2 * initWindow
	aliveWindow = 90 * time.Second
)

// sessionPath is one underlying connection of a session. Each carries its own
// codec because every connection performs its own key exchange.
type sessionPath struct {
	conn Conn
	enc  *codec
	// stat measures how fast this carrier drains; weight is its share of the
	// next frames. Both are nil for the fallback path that has no session.
	stat   *laneStat
	weight *atomic.Int32
	// credit is used by the smooth weighted round-robin in pickPath and is
	// guarded by Session.schedMu.
	credit int32
}

type Session struct {
	tr       *traceStat
	conn     Conn
	enc      *codec
	sha      *Shaper
	mu       sync.Mutex
	streams  map[uint16]*Stream
	nextID   uint16
	acceptCh chan *Stream
	closed   chan struct{}
	once     sync.Once
	dieErr   error
	bytes    int64
	birth    time.Time
	maxAge   time.Duration
	budget   int64
	retired  bool

	// Several connections can carry one session. Sends rotate over them and
	// each connection is read by its own goroutine, so a stalled or lossy
	// connection only holds back the frames it carries.
	paths  []*sessionPath
	pathMu sync.Mutex
	// snap is a copy of paths that the scheduler reads without allocating on
	// the send path. It is rebuilt whenever the path set changes.
	snap []*sessionPath
	// schedMu guards the per-path credit used by pickPath.
	schedMu sync.Mutex
	// lastRebalance throttles the per-path weight recomputation.
	lastRebalance time.Time
	// token identifies the session when additional connections attach to it.
	token [8]byte
	// sendCh decouples writers from the read loop; see send and writeLoop.
	sendCh chan outFrame
}

func (s *Session) addPath(conn Conn, enc *codec) {
	p := newPath(conn, enc)
	s.pathMu.Lock()
	s.paths = append(s.paths, p)
	s.rebuildSnapLocked()
	s.pathMu.Unlock()
	s.sha.Wait(0)
	go s.readPath(p)
}

// rebuildSnapLocked refreshes the scheduler's view of the path set. The caller
// holds pathMu. Replacing the slice rather than editing it keeps readers safe,
// because a reader only ever holds an old, immutable header.
func (s *Session) rebuildSnapLocked() {
	next := make([]*sessionPath, len(s.paths))
	copy(next, s.paths)
	s.snap = next
}

// snapshot returns the current path set without allocating.
func (s *Session) snapshot() []*sessionPath {
	s.pathMu.Lock()
	local := s.snap
	s.pathMu.Unlock()
	return local
}

// newPath builds a path with its measurement and an even starting weight, so a
// fresh carrier gets a fair share until its rate has been measured.
func newPath(conn Conn, enc *codec) *sessionPath {
	w := &atomic.Int32{}
	w.Store(laneMaxWeight)
	return &sessionPath{conn: conn, enc: enc, stat: &laneStat{}, weight: w}
}

// pickPath returns the path for the next frame. With several carriers it runs a
// smooth weighted round-robin over the measured shares, so a slow or throttled
// carrier receives proportionally fewer frames instead of holding back the
// session.
func (s *Session) pickPath() *sessionPath {
	local := s.snapshot()

	switch len(local) {
	case 0:
		return &sessionPath{conn: s.conn, enc: s.enc}
	case 1:
		return local[0]
	}

	s.schedMu.Lock()
	defer s.schedMu.Unlock()
	var best *sessionPath
	total := int32(0)
	bestCredit := int32(-1 << 30)
	for _, p := range local {
		if p.weight == nil {
			continue
		}
		w := p.weight.Load()
		total += w
		p.credit += w
		if best == nil || p.credit > bestCredit {
			best = p
			bestCredit = p.credit
		}
	}
	if best == nil {
		return local[0]
	}
	best.credit -= total
	return best
}

func NewSession(c Conn, sh *Shaper, secret []byte, client bool) (*Session, error) {
	set, err := NewSecretSet(secret)
	if err != nil {
		c.Close()
		return nil, err
	}
	return NewSessionSet(c, sh, set, client)
}

// NewSessionSet is NewSession with an explicit rotation set.
func NewSessionSet(c Conn, sh *Shaper, set *SecretSet, client bool) (*Session, error) {
	c2s, s2c, err := exchangeSet(c, set, client)
	if err != nil {
		c.Close()
		return nil, err
	}
	enc, err := newCodec(c2s, s2c, client)
	if err != nil {
		c.Close()
		return nil, err
	}
	s := newSessionCore(c, enc, sh)
	s.paths = []*sessionPath{newPath(c, enc)}
	s.rebuildSnapLocked()
	go s.writeLoop()
	go s.readPath(s.paths[0])
	return s, nil
}

// NewSessionMulti is NewSessionSet for a client that intends to attach more
// connections to this session. It announces the session token as the first
// frame, which is what lets the server match later attachments. Callers that do
// not need multipath keep using NewSessionSet, whose wire format does not change.
func NewSessionMulti(c Conn, sh *Shaper, set *SecretSet) (*Session, error) {
	s, err := NewSessionSet(c, sh, set, true)
	if err != nil {
		return nil, err
	}
	tok := s.token
	if err := s.send(frame{typ: tHello, pay: tok[:]}); err != nil {
		c.Close()
		return nil, err
	}
	return s, nil
}

func newSessionCore(c Conn, enc *codec, sh *Shaper) *Session {
	s := &Session{
		birth:    time.Now(),
		enc:      enc,
		conn:     c,
		sha:      sh,
		streams:  make(map[uint16]*Stream, 64),
		nextID:   1,
		acceptCh: make(chan *Stream, 64),
		closed:   make(chan struct{}),
		sendCh:   make(chan outFrame, 1024),
	}
	if _, err := rand.Read(s.token[:]); err != nil {
		c.Close()
		return s
	}
	if traceOn {
		s.tr = newTraceStat()
		traceReg.Store(s, s.tr)
	}
	return s
}

// Token identifies this session so additional connections can attach to it.
func (s *Session) Token() [8]byte { return s.token }

type BondRegistry struct {
	mu sync.Mutex
	m  map[[8]byte]*Session
}

func NewBondRegistry() *BondRegistry {
	return &BondRegistry{m: make(map[[8]byte]*Session)}
}

func (r *BondRegistry) put(t [8]byte, s *Session) {
	r.mu.Lock()
	r.m[t] = s
	r.mu.Unlock()
}

func (r *BondRegistry) get(t [8]byte) *Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[t]
}

func (r *BondRegistry) del(t [8]byte) {
	r.mu.Lock()
	delete(r.m, t)
	r.mu.Unlock()
}

// NewSessionBonded is the server-side constructor. It reads the first frame to
// see whether this connection wants to join an existing session (tAttach) or
// starts a new one. A peer that never sends tAttach behaves exactly as before.
// It returns a nil session when the connection was attached to another one.
func NewSessionBonded(c Conn, sh *Shaper, set *SecretSet, reg *BondRegistry) (*Session, error) {
	c2s, s2c, err := exchangeSet(c, set, false)
	if err != nil {
		c.Close()
		return nil, err
	}
	enc, err := newCodec(c2s, s2c, false)
	if err != nil {
		c.Close()
		return nil, err
	}
	first := newPath(c, enc)
	c.SetReadDeadline(time.Now().Add(aliveWindow))
	f, err := readFrameFrom(c, enc)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		c.Close()
		return nil, err
	}
	if os.Getenv("CDT_DEBUG_BOND") != "" {
		log.Printf("cdt: bond first frame typ=%d len=%d", f.typ, len(f.pay))
	}
	if f.typ == tAttach && len(f.pay) == 8 {
		var tok [8]byte
		copy(tok[:], f.pay)
		host := reg.get(tok)
		if host == nil {
			c.Close()
			return nil, errors.New("cdt: attach to unknown session")
		}
		host.addPath(c, enc)
		return nil, nil
	}

	s := newSessionCore(c, enc, sh)
	if f.typ == tHello && len(f.pay) == 8 {
		// The client picked the token so it can attach more connections later.
		// Do not block here waiting for the next frame: the peer's next move is
		// to attach its extra lanes, and those need this accept loop to be free
		// again. Hand the connection to readPath instead.
		copy(s.token[:], f.pay)
		s.paths = []*sessionPath{first}
		s.rebuildSnapLocked()
		reg.put(s.token, s)
		go func() {
			<-s.closed
			reg.del(s.token)
		}()
		go s.writeLoop()
		go s.readPath(first)
		return s, nil
	}
	s.paths = []*sessionPath{first}
	s.rebuildSnapLocked()
	reg.put(s.token, s)
	go func() {
		<-s.closed
		reg.del(s.token)
	}()
	go s.writeLoop()
	s.handle(f)
	go s.readPath(first)
	return s, nil
}

// AddPath performs the key exchange on an extra connection and attaches it to
// this session. Frames then rotate across all attached connections.
func (s *Session) AddPath(c Conn, set *SecretSet, client bool) error {
	c2s, s2c, err := exchangeSet(c, set, client)
	if err != nil {
		c.Close()
		return err
	}
	enc, err := newCodec(c2s, s2c, client)
	if err != nil {
		c.Close()
		return err
	}
	tok := s.token
	if _, err := c.Write(s.sha.Wrap(enc.seal(encodeFrame(frame{typ: tAttach, pay: tok[:]})))); err != nil {
		c.Close()
		return err
	}
	s.addPath(c, enc)
	return nil
}

func (s *Session) Closed() <-chan struct{} {
	return s.closed
}

func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dieErr
}

func (s *Session) shutdown(err error) {
	s.once.Do(func() {
		s.mu.Lock()
		s.dieErr = err
		streams := make([]*Stream, 0, len(s.streams))
		for _, st := range s.streams {
			streams = append(streams, st)
		}
		s.streams = make(map[uint16]*Stream)
		s.mu.Unlock()
		close(s.closed)
		for _, st := range streams {
			st.remoteClose()
		}
		s.conn.Close()
	})
}

func (s *Session) Close() {
	s.shutdown(io.EOF)
}

// outFrame is one sealed frame waiting to be written, together with the path it
// will leave on.
type outFrame struct {
	b []byte
	p *sessionPath
}

func (s *Session) send(f frame) error {
	select {
	case <-s.closed:
		return io.ErrClosedPipe
	default:
	}
	p := s.pickPath()
	b := s.sha.Wrap(p.enc.seal(encodeFrame(f)))
	if s.tr != nil {
		s.tr.add(int(f.typ), len(b))
	}
	// Queue instead of writing inline. A transport may block on its own flow
	// control (HTTP/2 send window), and writing from the read loop would stall
	// the very path that returns that credit, deadlocking the session.
	select {
	case s.sendCh <- outFrame{b: b, p: p}:
		return nil
	case <-s.closed:
		return io.ErrClosedPipe
	}
}

// writeLoop drains the send queue. Pacing happens here rather than in the
// caller, so shaping delays never block a reader.
func (s *Session) writeLoop() {
	for {
		select {
		case <-s.closed:
			return
		case o := <-s.sendCh:
			s.sha.Wait(len(o.b))
			start := time.Now()
			if _, err := o.p.conn.Write(o.b); err != nil {
				s.shutdown(err)
				return
			}
			// Record how long the carrier took to accept the frame and, a few
			// times per second, re-divide the session's traffic according to
			// what each carrier has actually been draining.
			if o.p.stat != nil {
				o.p.stat.observe(len(o.b), time.Since(start))
			}
			if time.Since(s.lastRebalance) >= laneWindow {
				s.lastRebalance = time.Now()
				s.rebalance()
			}
			if s.budget > 0 {
				s.mu.Lock()
				s.bytes += int64(len(o.b))
				if s.bytes >= s.budget {
					s.retired = true
				}
				s.mu.Unlock()
			}
		}
	}
}

func (s *Session) SetBudget(n int64) {
	s.mu.Lock()
	s.budget = n
	s.mu.Unlock()
}

func (s *Session) SetMaxAge(d time.Duration) {
	s.mu.Lock()
	s.maxAge = d
	s.mu.Unlock()
}

func (s *Session) Retired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired {
		return true
	}
	if s.maxAge > 0 && time.Since(s.birth) > s.maxAge {
		return true
	}
	return false
}

func (s *Session) Ping() error {
	return s.send(frame{typ: tPing})
}

// readPath reads one underlying connection until it fails. A session with
// several paths runs one of these per path; a dead path simply stops feeding
// frames instead of tearing the session down.
func (s *Session) readPath(p *sessionPath) {
	first := p.conn == s.conn
	for {
		p.conn.SetReadDeadline(time.Now().Add(aliveWindow))
		f, err := s.readFrameFrom(p)
		if err != nil {
			if first {
				s.shutdown(err)
			} else {
				s.dropPath(p)
			}
			return
		}
		p.conn.SetReadDeadline(time.Time{})
		s.handle(f)
	}
}

func (s *Session) dropPath(p *sessionPath) {
	s.pathMu.Lock()
	for i, cur := range s.paths {
		if cur == p {
			s.paths = append(s.paths[:i], s.paths[i+1:]...)
			break
		}
	}
	s.rebuildSnapLocked()
	s.pathMu.Unlock()
	p.conn.Close()
}

func (s *Session) readFrameFrom(p *sessionPath) (frame, error) {
	return readFrameFrom(p.conn, p.enc)
}

// readFrameFrom decodes one framed record from a connection using its codec.
func readFrameFrom(c Conn, enc *codec) (frame, error) {
	var h [8]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return frame{}, err
	}
	pad := int(binary.BigEndian.Uint32(h[0:]))
	n := int(binary.BigEndian.Uint32(h[4:]))
	if pad < 0 || n < 0 || pad+n > maxEnvelope {
		return frame{}, errBadEnvelope
	}
	buf := make([]byte, pad+n)
	if _, err := io.ReadFull(c, buf); err != nil {
		return frame{}, err
	}
	if n == 0 {
		return frame{}, errShortFrame
	}
	plain, err := enc.open(buf[pad:])
	if err != nil {
		return frame{}, err
	}
	pipeAdd(&pipeFrame, len(plain))
	return decodeFrame(plain)
}

func (s *Session) handle(f frame) {
	switch f.typ {
	case tPing:
		return
	case tOpen:
		st := newStream(s, f.sid, f.pay)
		s.mu.Lock()
		if _, dup := s.streams[f.sid]; dup {
			s.mu.Unlock()
			return
		}
		s.streams[f.sid] = st
		s.mu.Unlock()
		select {
		case s.acceptCh <- st:
		default:
			st.Close()
		}
	case tData:
		s.mu.Lock()
		st := s.streams[f.sid]
		s.mu.Unlock()
		if st != nil {
			st.deliver(f.seq, f.pay)
		}
	case tWin:
		s.mu.Lock()
		st := s.streams[f.sid]
		s.mu.Unlock()
		if st != nil && len(f.pay) == 4 {
			st.addWin(int32(binary.BigEndian.Uint32(f.pay)))
		}
	case tClose:
		s.mu.Lock()
		st := s.streams[f.sid]
		delete(s.streams, f.sid)
		s.mu.Unlock()
		if st != nil {
			st.remoteClose()
		}
	}
}

func (s *Session) OpenStream(payload []byte) (*Stream, error) {
	select {
	case <-s.closed:
		return nil, io.ErrClosedPipe
	default:
	}
	s.mu.Lock()
	id := s.nextID
	s.nextID += 2
	st := newStream(s, id, payload)
	s.streams[id] = st
	s.mu.Unlock()
	s.sha.jitter()
	if err := s.send(frame{typ: tOpen, sid: id, pay: payload}); err != nil {
		st.remoteClose()
		return nil, err
	}
	return st, nil
}

func (s *Session) AcceptStream() (*Stream, error) {
	select {
	case st := <-s.acceptCh:
		return st, nil
	case <-s.closed:
		return nil, io.ErrClosedPipe
	}
}

type Stream struct {
	s      *Session
	id     uint16
	open   []byte
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	pkts   [][]byte
	dgram  bool
	win    int32
	used   int32
	last   time.Time
	eof    bool
	closed bool

	// sendSeq numbers outgoing data frames; recvSeq is the next frame expected
	// from the peer and rbuf holds frames that arrived ahead of it. With a
	// single ordered path this reassembly completes immediately, so the fast
	// path is unchanged; with several paths it repairs the interleaving.
	sendSeq uint32
	recvSeq uint32
	rbuf    map[uint32][]byte
}

func newStream(s *Session, id uint16, payload []byte) *Stream {
	st := &Stream{s: s, id: id, open: payload, win: initWindow}
	st.dgram = bytes.HasPrefix(payload, []byte("udp://"))
	st.cond = sync.NewCond(&st.mu)
	return st
}

func (st *Stream) Datagram() bool {
	return st.dgram
}

func (st *Stream) WritePacket(p []byte) error {
	st.mu.Lock()
	for st.win < int32(len(p)) && !st.closed {
		st.cond.Wait()
	}
	if st.closed {
		st.mu.Unlock()
		return io.ErrClosedPipe
	}
	st.win -= int32(len(p))
	st.mu.Unlock()
	return st.s.send(frame{typ: tData, sid: st.id, seq: st.takeSeq(), pay: p})
}

func (st *Stream) ReadPacket() ([]byte, error) {
	st.mu.Lock()
	for len(st.pkts) == 0 && !st.eof && !st.closed {
		st.cond.Wait()
	}
	if len(st.pkts) == 0 {
		closed := st.closed
		st.mu.Unlock()
		if closed {
			return nil, io.ErrClosedPipe
		}
		return nil, io.EOF
	}
	p := st.pkts[0]
	st.pkts = st.pkts[1:]
	st.used += int32(len(p))
	credit := int32(0)
	if st.used >= creditStep {
		credit = st.used
		st.used = 0
	}
	st.mu.Unlock()
	if credit > 0 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(credit))
		st.s.send(frame{typ: tWin, sid: st.id, pay: b[:]})
	}
	return p, nil
}

func (st *Stream) Open() []byte {
	return st.open
}

func (st *Stream) ID() uint16 {
	return st.id
}

// takeSeq hands out the next frame number for this stream. It must be called
// with st.mu held or before the stream is shared; Write holds the lock, and
// packet writes take it too after this change.
func (st *Stream) takeSeq() uint32 {
	st.mu.Lock()
	seq := st.sendSeq
	st.sendSeq++
	st.mu.Unlock()
	return seq
}

func (st *Stream) deliver(seq uint32, b []byte) {
	st.mu.Lock()
	if st.closed || st.eof {
		st.mu.Unlock()
		return
	}
	if st.dgram {
		if len(st.pkts) > 1024 {
			st.mu.Unlock()
			st.Close()
			return
		}
		p := make([]byte, len(b))
		copy(p, b)
		st.pkts = append(st.pkts, p)
		st.cond.Broadcast()
		st.mu.Unlock()
		return
	}
	if st.buf.Len()+st.rbufBytes()+len(b) > maxBuffer {
		st.mu.Unlock()
		st.Close()
		return
	}
	// Frames may arrive out of order when they travel over several paths.
	// Hold anything ahead of the expected number until the gap is filled.
	if seq == st.recvSeq {
		st.buf.Write(b)
		st.recvSeq++
		for {
			next, ok := st.rbuf[st.recvSeq]
			if !ok {
				break
			}
			st.buf.Write(next)
			delete(st.rbuf, st.recvSeq)
			st.recvSeq++
		}
	} else if seq > st.recvSeq {
		if st.rbuf == nil {
			st.rbuf = make(map[uint32][]byte)
		}
		if _, dup := st.rbuf[seq]; !dup {
			cp := make([]byte, len(b))
			copy(cp, b)
			st.rbuf[seq] = cp
		}
	}
	// seq < recvSeq means a duplicate or a very late frame; drop it.
	st.cond.Broadcast()
	st.mu.Unlock()
}

// rbufBytes is the number of bytes held out of order, so the memory cap counts
// them as well.
func (st *Stream) rbufBytes() int {
	n := 0
	for _, v := range st.rbuf {
		n += len(v)
	}
	return n
}

func (st *Stream) remoteClose() {
	st.mu.Lock()
	st.eof = true
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *Stream) addWin(n int32) {
	st.mu.Lock()
	st.win += n
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *Stream) Read(p []byte) (int, error) {
	st.mu.Lock()
	for st.buf.Len() == 0 && !st.eof && !st.closed {
		st.cond.Wait()
	}
	if st.buf.Len() == 0 {
		closed := st.closed
		st.mu.Unlock()
		if closed {
			return 0, io.ErrClosedPipe
		}
		return 0, io.EOF
	}
	n, _ := st.buf.Read(p)
	pipeAdd(&pipeStream, n)
	st.used += int32(n)
	credit := int32(0)
	if st.used >= creditStep {
		credit = st.used
		st.used = 0
	}
	st.mu.Unlock()
	if credit > 0 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(credit))
		st.s.send(frame{typ: tWin, sid: st.id, pay: b[:]})
	}
	return n, nil
}

func (st *Stream) Write(p []byte) (int, error) {
	total := 0
	if st.s.tr != nil {
		st.s.tr.addIn(len(p))
	}
	for len(p) > 0 {
		n := len(p)
		if lim := st.s.sha.FrameChunk(); n > lim {
			n = lim
		}
		st.mu.Lock()
		for st.win < int32(n) && !st.closed {
			st.cond.Wait()
		}
		if st.closed {
			st.mu.Unlock()
			return total, io.ErrClosedPipe
		}
		st.win -= int32(n)
		slow := false
		if time.Since(st.last) > 200*time.Millisecond {
			st.last = time.Now()
			slow = true
		}
		st.mu.Unlock()
		if slow {
			st.s.sha.jitter()
		}
		if err := st.s.send(frame{typ: tData, sid: st.id, seq: st.takeSeq(), pay: p[:n]}); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (st *Stream) Close() error {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return nil
	}
	st.closed = true
	st.eof = true
	st.cond.Broadcast()
	st.mu.Unlock()
	st.s.mu.Lock()
	if cur, ok := st.s.streams[st.id]; ok && cur == st {
		delete(st.s.streams, st.id)
	}
	st.s.mu.Unlock()
	st.s.send(frame{typ: tClose, sid: st.id})
	return nil
}

var (
	traceOn   = os.Getenv("CDT_TRACE") != ""
	traceReg  sync.Map
	traceDump sync.Mutex
)

type traceStat struct {
	mu   sync.Mutex
	n    [8]int64
	byt  [8]int64
	hist map[int]int
	inp  map[int]int
}

func newTraceStat() *traceStat {
	return &traceStat{hist: make(map[int]int, 4096), inp: make(map[int]int, 4096)}
}

func (t *traceStat) add(typ, size int) {
	if typ < 0 || typ >= 8 {
		return
	}
	t.mu.Lock()
	t.n[typ]++
	t.byt[typ] += int64(size)
	t.hist[size]++
	t.mu.Unlock()
}

func (t *traceStat) addIn(n int) {
	t.mu.Lock()
	t.inp[n]++
	t.mu.Unlock()
}

func (t *traceStat) dump(tag string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var total int64
	for i := 0; i < 8; i++ {
		if t.n[i] > 0 {
			fmt.Fprintf(os.Stderr, "TRACE %s typ=%d n=%d bytes=%d\n", tag, i, t.n[i], t.byt[i])
			total += t.byt[i]
		}
	}
	fmt.Fprintf(os.Stderr, "TRACE %s total_bytes=%d\n", tag, total)
	kept := 0
	for size, cnt := range t.inp {
		if cnt > 50 {
			fmt.Fprintf(os.Stderr, "TRACE %s input=%d n=%d\n", tag, size, cnt)
			kept++
			if kept > 20 {
				break
			}
		}
	}
	kept = 0
	for size, cnt := range t.hist {
		if cnt > 50 {
			fmt.Fprintf(os.Stderr, "TRACE %s size=%d n=%d\n", tag, size, cnt)
			kept++
			if kept > 20 {
				break
			}
		}
	}
}

func TraceDump() {
	traceDump.Lock()
	defer traceDump.Unlock()
	i := 0
	traceReg.Range(func(k, v any) bool {
		i++
		v.(*traceStat).dump(fmt.Sprintf("s%d", i))
		return true
	})
}
