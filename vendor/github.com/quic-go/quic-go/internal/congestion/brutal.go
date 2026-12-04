package congestion

import (
	"os"
	"strconv"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/logging"
)

// brutalSender is a fixed-rate congestion controller: it does not back off when
// packets are lost. On a lossy but high-capacity link, ordinary loss-based
// controllers collapse to a fraction of the available bandwidth because they
// treat every loss as congestion. Brutal keeps sending at the configured rate
// and relies on QUIC retransmission to fill the gaps.
//
// This is the same idea Hysteria's Brutal uses. The rate comes from the
// CDT_BRUTAL_RATE environment variable in bits per second; when unset the
// sender falls back to a conservative 100 Mbps.
type brutalSender struct {
	rttStats *utils.RTTStats

	maxDatagramSize protocol.ByteCount
	rate            protocol.ByteCount // bytes per second
	gain            float64

	lastSendTime  time.Time
	lastCongEvent time.Time

	// Token bucket state for pacing. Brutal knows the exact rate it wants, so
	// spreading packets over time is what keeps the bottleneck queue short
	// instead of dumping a whole window at once and forcing the link to drop
	// the excess.
	tokens   float64
	lastFill time.Time
}

func brutalRate() protocol.ByteCount {
	if v := os.Getenv("CDT_BRUTAL_RATE"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return protocol.ByteCount(n / 8)
		}
	}
	return 100 * 1000 * 1000 / 8
}

func newBrutalSender(rttStats *utils.RTTStats, initialMaxDatagramSize protocol.ByteCount) *brutalSender {
	return &brutalSender{
		rttStats:        rttStats,
		maxDatagramSize: initialMaxDatagramSize,
		rate:            brutalRate(),
		gain:            1.5,
	}
}

// window is the amount of data allowed in flight. It is rate times the round
// trip time, with a floor on the RTT so that a momentarily small sample does
// not shrink the window to nothing.
func (b *brutalSender) window() protocol.ByteCount {
	rtt := b.rttStats.SmoothedRTT()
	if rtt < 200*time.Millisecond {
		rtt = 200 * time.Millisecond
	}
	w := protocol.ByteCount(float64(b.rate) * rtt.Seconds() * b.gain)
	if w < 4*b.maxDatagramSize {
		w = 4 * b.maxDatagramSize
	}
	return w
}

func (b *brutalSender) TimeUntilSend(bytesInFlight protocol.ByteCount) time.Time {
	w := b.window()
	if bytesInFlight >= w {
		return time.Now().Add(time.Millisecond)
	}
	return time.Time{}
}

// HasPacingBudget spreads the configured rate over time with a token bucket.
// Without it the window is released as one burst, which overruns shallow
// bottleneck queues and turns the surplus into retransmissions.
func (b *brutalSender) HasPacingBudget(now time.Time) bool {
	if b.rate <= 0 {
		return true
	}
	if b.lastFill.IsZero() {
		b.lastFill = now
		b.tokens = float64(b.maxDatagramSize) * 4
	}
	if elapsed := now.Sub(b.lastFill).Seconds(); elapsed > 0 {
		b.tokens += float64(b.rate) * elapsed
		b.lastFill = now
		// Cap the burst at one window worth of tokens so a long idle period
		// cannot be repaid as a flood.
		if max := float64(b.rate) * 0.05; b.tokens > max {
			b.tokens = max
		}
	}
	if b.tokens >= float64(b.maxDatagramSize) {
		b.tokens -= float64(b.maxDatagramSize)
		return true
	}
	return false
}

func (b *brutalSender) OnPacketSent(sentTime time.Time, _ protocol.ByteCount, _ protocol.PacketNumber, _ protocol.ByteCount, _ bool) {
	b.lastSendTime = sentTime
}

func (b *brutalSender) CanSend(bytesInFlight protocol.ByteCount) bool {
	return bytesInFlight < b.window()
}

func (b *brutalSender) MaybeExitSlowStart() {}

func (b *brutalSender) OnPacketAcked(_ protocol.PacketNumber, _ protocol.ByteCount, _ protocol.ByteCount, _ time.Time) {
}

// OnCongestionEvent deliberately ignores loss: that is the entire point.
func (b *brutalSender) OnCongestionEvent(protocol.PacketNumber, protocol.ByteCount, protocol.ByteCount) {
	b.lastCongEvent = time.Now()
}

func (b *brutalSender) OnRetransmissionTimeout(bool) {}

func (b *brutalSender) SetMaxDatagramSize(s protocol.ByteCount) { b.maxDatagramSize = s }

func (b *brutalSender) InSlowStart() bool { return false }
func (b *brutalSender) InRecovery() bool  { return false }

func (b *brutalSender) GetCongestionWindow() protocol.ByteCount { return b.window() }

// NewSender picks the congestion controller. Brutal is selected whenever
// CDT_BRUTAL is set in the environment, which the CDT packages set by default;
// otherwise the standard loss-based controller is used.
func NewSender(rttStats *utils.RTTStats, initialMaxDatagramSize protocol.ByteCount, tracer *logging.ConnectionTracer) SendAlgorithmWithDebugInfos {
	if os.Getenv("CDT_BRUTAL") != "" {
		return newBrutalSender(rttStats, initialMaxDatagramSize)
	}
	return NewCubicSender(DefaultClock{}, rttStats, initialMaxDatagramSize, true, tracer)
}
