package common

import (
	"math"
	"math/bits"
	"time"

	"github.com/apernet/quic-go/congestion"
)

const (
	maxBurstPackets               = 10
	maxBurstPacingDelayMultiplier = 4
)

// mulDivSat computes floor(a * b / denom) using 128-bit arithmetic and saturates at math.MaxInt64.
func mulDivSat(a, b, denom uint64) congestion.ByteCount {
	if a == 0 || b == 0 || denom == 0 {
		return 0
	}
	hi, lo := bits.Mul64(a, b)
	if hi >= denom {
		return congestion.ByteCount(math.MaxInt64)
	}
	q, _ := bits.Div64(hi, lo, denom)
	if q > math.MaxInt64 {
		return congestion.ByteCount(math.MaxInt64)
	}
	return congestion.ByteCount(q)
}

// Pacer implements a token bucket pacing algorithm.
type Pacer struct {
	budgetAtLastSent congestion.ByteCount
	maxDatagramSize  congestion.ByteCount
	lastSentTime     time.Time
	getBandwidth     func() congestion.ByteCount // in bytes/s
}

func NewPacer(getBandwidth func() congestion.ByteCount) *Pacer {
	p := &Pacer{
		budgetAtLastSent: maxBurstPackets * congestion.InitialPacketSizeIPv4,
		maxDatagramSize:  congestion.InitialPacketSizeIPv4,
		getBandwidth:     getBandwidth,
	}
	return p
}

func (p *Pacer) SentPacket(sendTime time.Time, size congestion.ByteCount) {
	budget := p.Budget(sendTime)
	if size > budget {
		p.budgetAtLastSent = 0
	} else {
		p.budgetAtLastSent = budget - size
	}
	p.lastSentTime = sendTime
}

func (p *Pacer) Budget(now time.Time) congestion.ByteCount {
	if p.lastSentTime.IsZero() {
		return p.maxBurstSize()
	}
	maxBurst := p.maxBurstSize()
	if now.Before(p.lastSentTime) {
		return min(maxBurst, p.budgetAtLastSent)
	}
	bw := p.getBandwidth()
	if bw <= 0 {
		return min(maxBurst, p.budgetAtLastSent)
	}
	deltaNs := now.Sub(p.lastSentTime).Nanoseconds()
	if deltaNs <= 0 {
		return min(maxBurst, p.budgetAtLastSent)
	}
	added := mulDivSat(uint64(bw), uint64(deltaNs), 1e9)
	budget := congestion.ByteCount(math.MaxInt64)
	if p.budgetAtLastSent <= congestion.ByteCount(math.MaxInt64)-added {
		budget = p.budgetAtLastSent + added
	}
	return min(maxBurst, budget)
}

func (p *Pacer) maxBurstSize() congestion.ByteCount {
	bw := p.getBandwidth()
	var burstByDelay congestion.ByteCount
	if bw > 0 {
		burstByDelay = mulDivSat(uint64((maxBurstPacingDelayMultiplier * congestion.MinPacingDelay).Nanoseconds()), uint64(bw), 1e9)
	}
	return max(
		burstByDelay,
		maxBurstPackets*p.maxDatagramSize,
	)
}

// TimeUntilSend returns when the next packet should be sent.
// It returns the zero value of time.Time if a packet can be sent immediately.
func (p *Pacer) TimeUntilSend() time.Time {
	if p.budgetAtLastSent >= p.maxDatagramSize {
		return time.Time{}
	}
	bwRaw := p.getBandwidth()
	if bwRaw <= 0 {
		return p.lastSentTime.Add(congestion.MinPacingDelay)
	}
	bw := uint64(bwRaw)
	need := uint64(p.maxDatagramSize - p.budgetAtLastSent)
	// Compute ceil(1e9 * need / bw) using 128-bit arithmetic to avoid uint64 overflow.
	hi, lo := bits.Mul64(1e9, need)
	var d uint64
	if hi >= bw {
		d = math.MaxInt64
	} else {
		q, rem := bits.Div64(hi, lo, bw)
		if rem > 0 && q < math.MaxInt64 {
			q++
		}
		if q > math.MaxInt64 {
			q = math.MaxInt64
		}
		d = q
	}
	return p.lastSentTime.Add(max(congestion.MinPacingDelay, time.Duration(d)*time.Nanosecond))
}

func (p *Pacer) SetMaxDatagramSize(s congestion.ByteCount) {
	p.maxDatagramSize = s
}
