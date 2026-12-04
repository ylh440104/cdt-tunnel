package cdt

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

const (
	initWindow  = 4 * 1024 * 1024
	creditStep  = 64 * 1024
	maxChunk    = 64 * 1024
	maxBuffer   = 2 * initWindow
	aliveWindow = 90 * time.Second
)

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
	s := &Session{
		birth:    time.Now(),
		enc:      enc,
		conn:     c,
		sha:      sh,
		streams:  make(map[uint16]*Stream, 64),
		nextID:   1,
		acceptCh: make(chan *Stream, 64),
		closed:   make(chan struct{}),
	}
	if traceOn {
		s.tr = newTraceStat()
		traceReg.Store(s, s.tr)
	}
	go s.readLoop()
	return s, nil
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

func (s *Session) send(f frame) error {
	select {
	case <-s.closed:
		return io.ErrClosedPipe
	default:
	}
	b := s.sha.Wrap(s.enc.seal(encodeFrame(f)))
	if s.tr != nil {
		s.tr.add(int(f.typ), len(b))
	}
	s.sha.Wait(len(b))
	_, err := s.conn.Write(b)
	if err == nil && s.budget > 0 {
		s.mu.Lock()
		s.bytes += int64(len(b))
		if s.bytes >= s.budget {
			s.retired = true
		}
		s.mu.Unlock()
	}
	return err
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

func (s *Session) readLoop() {
	for {
		s.conn.SetReadDeadline(time.Now().Add(aliveWindow))
		f, err := s.readFrame()
		if err != nil {
			s.shutdown(err)
			return
		}
		s.conn.SetReadDeadline(time.Time{})
		s.handle(f)
	}
}

func (s *Session) readFrame() (frame, error) {
	var h [8]byte
	if _, err := io.ReadFull(s.conn, h[:]); err != nil {
		return frame{}, err
	}
	pad := int(binary.BigEndian.Uint32(h[0:]))
	n := int(binary.BigEndian.Uint32(h[4:]))
	if pad < 0 || n < 0 || pad+n > maxEnvelope {
		return frame{}, errBadEnvelope
	}
	buf := make([]byte, pad+n)
	if _, err := io.ReadFull(s.conn, buf); err != nil {
		return frame{}, err
	}
	if n == 0 {
		return frame{}, errShortFrame
	}
	plain, err := s.enc.open(buf[pad:])
	if err != nil {
		return frame{}, err
	}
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
