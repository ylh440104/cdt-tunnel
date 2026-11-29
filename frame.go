package cdt

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	mrand "math/rand/v2"
	"sync"
	"time"
)

const (
	tOpen       = 1
	tData       = 2
	tClose      = 3
	tWin        = 4
	maxEnvelope = 4 << 20
)

var (
	errShortFrame    = errors.New("cdt: short frame")
	errBadFrameLen   = errors.New("cdt: bad frame length")
	errShortEnvelope = errors.New("cdt: short envelope")
	errBadEnvelope   = errors.New("cdt: bad envelope")
)

type frame struct {
	typ byte
	sid uint16
	pay []byte
}

func encodeFrame(f frame) []byte {
	b := make([]byte, 7+len(f.pay))
	b[0] = f.typ
	binary.BigEndian.PutUint16(b[1:], f.sid)
	binary.BigEndian.PutUint32(b[3:], uint32(len(f.pay)))
	copy(b[7:], f.pay)
	return b
}

func decodeFrame(b []byte) (frame, error) {
	if len(b) < 7 {
		return frame{}, errShortFrame
	}
	n := int(binary.BigEndian.Uint32(b[3:]))
	if n < 0 || 7+n > len(b) {
		return frame{}, errBadFrameLen
	}
	return frame{typ: b[0], sid: binary.BigEndian.Uint16(b[1:]), pay: b[7 : 7+n]}, nil
}

type sizeClass struct {
	size   int
	weight int
}

var profiles = map[string][]sizeClass{
	"video": {
		{1436, 55}, {1280, 12}, {1024, 10}, {768, 8},
		{520, 8}, {300, 5}, {140, 2},
	},
	"api": {
		{1436, 18}, {1180, 14}, {900, 14}, {640, 16},
		{380, 16}, {180, 12}, {72, 7}, {44, 3},
	},
	"chat": {
		{1436, 6}, {900, 6}, {520, 8}, {300, 12},
		{180, 20}, {110, 22}, {72, 16}, {48, 10},
	},
	"live": {
		{1400, 74}, {1380, 12}, {1200, 6}, {700, 4},
		{320, 2}, {120, 2},
	},
	"bulk": {
		{1436, 70}, {1400, 10}, {1200, 8}, {900, 6},
		{600, 4}, {280, 2},
	},
}

func sampleSize(list []sizeClass) int {
	total := 0
	for _, c := range list {
		total += c.weight
	}
	if total <= 0 {
		return 0
	}
	r := mrand.IntN(total)
	for _, c := range list {
		r -= c.weight
		if r < 0 {
			return c.size
		}
	}
	return list[len(list)-1].size
}

type Shaper struct {
	PadMin   int
	PadMax   int
	JitterMs int
	Profile  string
	Rate     int

	once   sync.Once
	sizes  []sizeClass
	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func (s *Shaper) setup() {
	if s.Profile == "" {
		return
	}
	if list, ok := profiles[s.Profile]; ok {
		s.sizes = list
	}
}

func randInt(n int) int {
	if n <= 1 {
		return 0
	}
	if n > 1<<15 {
		n = 1 << 15
	}
	return mrand.IntN(n)
}

func (s *Shaper) Wait(n int) {
	if s == nil || s.Rate <= 0 {
		return
	}
	s.mu.Lock()
	now := time.Now()
	capacity := float64(s.Rate) / 10
	if s.last.IsZero() {
		s.tokens = capacity
	} else {
		s.tokens += now.Sub(s.last).Seconds() * float64(s.Rate)
	}
	if s.tokens > capacity {
		s.tokens = capacity
	}
	s.last = now
	s.tokens -= float64(n)
	need := -s.tokens
	s.mu.Unlock()
	if need > 0 {
		time.Sleep(time.Duration(need / float64(s.Rate) * float64(time.Second)))
	}
}

func (s *Shaper) Wrap(f []byte) []byte {
	if s == nil {
		return f
	}
	s.once.Do(s.setup)
	pad := 0
	if len(s.sizes) > 0 {
		target := sampleSize(s.sizes)
		if target > len(f) {
			pad = target - len(f)
		}
	} else if s.PadMax > s.PadMin {
		pad = s.PadMin + randInt(s.PadMax-s.PadMin)
	}
	if s.PadMin > 0 && pad < s.PadMin && s.PadMax > 0 && s.PadMax >= s.PadMin {
		pad = s.PadMin
	}
	if s.PadMax > 0 && pad > s.PadMax {
		pad = s.PadMax
	}
	b := make([]byte, 8+pad+len(f))
	binary.BigEndian.PutUint32(b[0:], uint32(pad))
	binary.BigEndian.PutUint32(b[4:], uint32(len(f)))
	if pad > 0 {
		rand.Read(b[8 : 8+pad])
	}
	copy(b[8+pad:], f)
	return b
}

func (s *Shaper) Unwrap(b []byte) ([]byte, error) {
	if len(b) < 8 {
		return nil, errShortEnvelope
	}
	pad := int(binary.BigEndian.Uint32(b[0:]))
	n := int(binary.BigEndian.Uint32(b[4:]))
	if pad < 0 || n < 0 || 8+pad+n > len(b) {
		return nil, errBadEnvelope
	}
	return b[8+pad : 8+pad+n], nil
}

func (s *Shaper) jitter() {
	if s == nil || s.JitterMs <= 0 {
		return
	}
	time.Sleep(time.Duration(randInt(s.JitterMs)) * time.Millisecond)
}
