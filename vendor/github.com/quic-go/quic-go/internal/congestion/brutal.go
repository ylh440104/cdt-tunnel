package congestion

import (
	"os"
	"strconv"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

const brutalMinWindowPackets = 32

const brutalGain = 1.5

type brutalSender struct {
	rttStats        *utils.RTTStats
	clock           Clock
	rate            protocol.ByteCount
	maxDatagramSize protocol.ByteCount
	pacer           *pacer
}

var (
	_ SendAlgorithm               = &brutalSender{}
	_ SendAlgorithmWithDebugInfos = &brutalSender{}
)

func brutalRate() protocol.ByteCount {
	v := os.Getenv("CDT_RATE_BPS")
	if v == "" {
		return 6250000
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return 6250000
	}
	return protocol.ByteCount(n)
}

func NewBrutalSender(rttStats *utils.RTTStats, maxDatagramSize protocol.ByteCount) *brutalSender {
	if maxDatagramSize == 0 {
		maxDatagramSize = protocol.ByteCount(protocol.InitialPacketSize)
	}
	b := &brutalSender{
		rttStats:        rttStats,
		clock:           DefaultClock{},
		rate:            brutalRate(),
		maxDatagramSize: maxDatagramSize,
	}
	b.pacer = newPacer(func() Bandwidth { return Bandwidth(b.rate * 8) })
	return b
}

func (b *brutalSender) window() protocol.ByteCount {
	rtt := b.rttStats.SmoothedRTT()
	if rtt <= 0 {
		rtt = 100 * time.Millisecond
	}
	if rtt > time.Second {
		rtt = time.Second
	}
	w := protocol.ByteCount(float64(b.rate) * rtt.Seconds() * brutalGain)
	min := b.maxDatagramSize * brutalMinWindowPackets
	if w < min {
		w = min
	}
	if b.maxDatagramSize > 0 {
		w -= w % b.maxDatagramSize
	}
	return w
}

func (b *brutalSender) TimeUntilSend(protocol.ByteCount) time.Time { return b.pacer.TimeUntilSend() }

func (b *brutalSender) HasPacingBudget(now time.Time) bool {
	return b.pacer.Budget(now) >= b.maxDatagramSize
}

func (b *brutalSender) OnPacketSent(t time.Time, _ protocol.ByteCount, _ protocol.PacketNumber, size protocol.ByteCount, _ bool) {
	b.pacer.SentPacket(t, size)
}

func (b *brutalSender) CanSend(bytesInFlight protocol.ByteCount) bool {
	return bytesInFlight < b.window()
}

func (b *brutalSender) MaybeExitSlowStart() {}

func (b *brutalSender) OnPacketAcked(protocol.PacketNumber, protocol.ByteCount, protocol.ByteCount, time.Time) {
}

func (b *brutalSender) OnCongestionEvent(protocol.PacketNumber, protocol.ByteCount, protocol.ByteCount) {
}

func (b *brutalSender) OnRetransmissionTimeout(bool) {}

func (b *brutalSender) SetMaxDatagramSize(s protocol.ByteCount) {
	if s > 0 {
		b.maxDatagramSize = s
		b.pacer.SetMaxDatagramSize(s)
	}
}

func (b *brutalSender) InSlowStart() bool { return false }

func (b *brutalSender) InRecovery() bool { return false }

func (b *brutalSender) GetCongestionWindow() protocol.ByteCount { return b.window() }
