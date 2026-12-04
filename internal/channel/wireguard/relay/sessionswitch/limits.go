package sessionswitch

import (
	"errors"
	"time"
)

// ErrUnknownMember is returned by the accounting API when no member carries the
// given ID.
var ErrUnknownMember = errors.New("sessionswitch: unknown member")

// RateLimit is a member's egress token bucket. Rate is the sustained bandwidth
// in bytes per second; Ceil is the bucket size and therefore the largest burst
// the member can absorb at once. A zero Rate disables the limit.
type RateLimit struct {
	Rate uint64
	Ceil uint64
}

// MemberStats is a point-in-time copy of one member's counters, seen from the
// member's side: Tx is traffic the member sent into the switch, Rx is traffic
// the switch delivered to it. Dropped counts packets discarded by the member's
// egress limit.
type MemberStats struct {
	ID         string
	AssignedIP string
	TxBytes    uint64
	TxPackets  uint64
	RxBytes    uint64
	RxPackets  uint64
	Dropped    uint64
}

// bucket is a token bucket with a burst ceiling. It is only touched while the
// switch lock is held, so it needs no synchronisation of its own.
type bucket struct {
	rate   float64
	ceil   float64
	tokens float64
	last   time.Time
}

func newBucket(limit RateLimit, now time.Time) *bucket {
	ceil := float64(limit.Ceil)
	if ceil < float64(limit.Rate) {
		ceil = float64(limit.Rate)
	}
	return &bucket{rate: float64(limit.Rate), ceil: ceil, tokens: ceil, last: now}
}

// allow reports whether n bytes may pass now, and consumes them if so.
func (b *bucket) allow(n int, now time.Time) bool {
	if b == nil || b.rate <= 0 {
		return true
	}
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens += b.rate * elapsed.Seconds()
		if b.tokens > b.ceil {
			b.tokens = b.ceil
		}
		b.last = now
	}
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}

// SetRateLimit installs or replaces a member's egress limit. A zero Rate
// removes it. The limit takes effect on the next datagram.
func (s *Switch) SetRateLimit(id string, limit RateLimit) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.members[id]
	if r == nil {
		return ErrUnknownMember
	}
	if limit.Rate == 0 {
		r.limiter = nil
		return nil
	}
	r.limiter = newBucket(limit, s.clock())
	return nil
}

// RemoveRateLimit clears a member's egress limit.
func (s *Switch) RemoveRateLimit(id string) error {
	return s.SetRateLimit(id, RateLimit{})
}

// RateLimits returns the configured limits keyed by member ID.
func (s *Switch) RateLimits() map[string]RateLimit {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]RateLimit, len(s.members))
	for id, r := range s.members {
		if r.limiter == nil {
			continue
		}
		out[id] = RateLimit{Rate: uint64(r.limiter.rate), Ceil: uint64(r.limiter.ceil)}
	}
	return out
}

// MemberStats returns counters for every member, ordered by ID so callers can
// compare snapshots.
func (s *Switch) MemberStats() []MemberStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]MemberStats, 0, len(s.members))
	for _, r := range s.members {
		out = append(out, MemberStats{
			ID:         r.id,
			AssignedIP: r.ip,
			TxBytes:    r.stats.txBytes,
			TxPackets:  r.stats.txPackets,
			RxBytes:    r.stats.rxBytes,
			RxPackets:  r.stats.rxPackets,
			Dropped:    r.stats.dropped,
		})
	}
	sortMemberStats(out)
	return out
}

func sortMemberStats(list []MemberStats) {
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].ID < list[j-1].ID; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
}
