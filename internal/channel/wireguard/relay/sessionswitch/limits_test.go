package sessionswitch

import (
	"testing"
	"time"
)

// establishedPair drives one handshake from a to b so later transport packets
// have a session to use.
func (f *fixture) establishedPair(aIdx, bIdx uint32) {
	f.t.Helper()
	f.expectForward(addrA, newInitiation(keyB, aIdx), "b", addrB)
	f.expectForward(addrB, newResponse(keyA, bIdx, aIdx), "a", addrA)
}

func TestRateLimitRejectsUnknownMember(t *testing.T) {
	f := newFixture(t)
	if err := f.sw.SetRateLimit("nobody", RateLimit{Rate: 1, Ceil: 1}); err != ErrUnknownMember {
		t.Fatalf("err = %v, want ErrUnknownMember", err)
	}
	if got := len(f.sw.RateLimits()); got != 0 {
		t.Fatalf("rate limits = %d, want 0", got)
	}
}

func TestRateLimitDropsExcessEgress(t *testing.T) {
	f := newFixture(t)
	const aIdx, bIdx = 0x1001, 0x2002
	f.establishedPair(aIdx, bIdx)

	// 100 B/s with a 100 byte bucket: two 37 byte packets fit, the third does not.
	if err := f.sw.SetRateLimit("b", RateLimit{Rate: 100, Ceil: 100}); err != nil {
		t.Fatalf("SetRateLimit: %v", err)
	}
	packet := newTransport(bIdx, "hello")
	for i := 0; i < 2; i++ {
		if got := f.sw.Handle(addrA, packet); got.Outcome != OutcomeForwarded {
			t.Fatalf("packet %d = %v/%s, want forwarded", i, got.Outcome, got.Reason)
		}
		*f.now = f.now.Add(time.Millisecond)
	}
	got := f.sw.Handle(addrA, packet)
	if got.Outcome != OutcomeDropped || got.Reason != "ratelimit" {
		t.Fatalf("third packet = %v/%s, want dropped/ratelimit", got.Outcome, got.Reason)
	}

	// One second of credit refills the bucket.
	*f.now = f.now.Add(time.Second)
	if got := f.sw.Handle(addrA, packet); got.Outcome != OutcomeForwarded {
		t.Fatalf("after refill = %v/%s, want forwarded", got.Outcome, got.Reason)
	}

	if n := f.sw.Stats().Dropped["ratelimit"]; n != 1 {
		t.Fatalf("ratelimit drops = %d, want 1", n)
	}
}

func TestRateLimitRemoveRestoresUnlimited(t *testing.T) {
	f := newFixture(t)
	const aIdx, bIdx = 0x1001, 0x2002
	f.establishedPair(aIdx, bIdx)

	if err := f.sw.SetRateLimit("b", RateLimit{Rate: 1, Ceil: 1}); err != nil {
		t.Fatalf("SetRateLimit: %v", err)
	}
	if got := f.sw.Handle(addrA, newTransport(bIdx, "hello")); got.Reason != "ratelimit" {
		t.Fatalf("first packet = %v/%s, want dropped/ratelimit", got.Outcome, got.Reason)
	}
	if err := f.sw.RemoveRateLimit("b"); err != nil {
		t.Fatalf("RemoveRateLimit: %v", err)
	}
	if got := f.sw.Handle(addrA, newTransport(bIdx, "hello")); got.Outcome != OutcomeForwarded {
		t.Fatalf("after removal = %v/%s, want forwarded", got.Outcome, got.Reason)
	}
}

func TestMemberStatsCountBothDirections(t *testing.T) {
	f := newFixture(t)
	const aIdx, bIdx = 0x1001, 0x2002
	f.establishedPair(aIdx, bIdx)

	packet := newTransport(bIdx, "hello")
	if got := f.sw.Handle(addrA, packet); got.Outcome != OutcomeForwarded {
		t.Fatalf("a->b = %v/%s, want forwarded", got.Outcome, got.Reason)
	}
	stats := f.sw.MemberStats()
	if len(stats) != 3 {
		t.Fatalf("member stats = %d, want 3", len(stats))
	}
	if stats[0].ID != "a" || stats[1].ID != "b" || stats[2].ID != "c" {
		t.Fatalf("stats not sorted by id: %v %v %v", stats[0].ID, stats[1].ID, stats[2].ID)
	}
	if stats[0].TxBytes != uint64(len(packet)) || stats[0].TxPackets != 1 {
		t.Fatalf("a tx = %d/%d, want %d/1", stats[0].TxBytes, stats[0].TxPackets, len(packet))
	}
	if stats[1].RxBytes != uint64(len(packet)) || stats[1].RxPackets != 1 {
		t.Fatalf("b rx = %d/%d, want %d/1", stats[1].RxBytes, stats[1].RxPackets, len(packet))
	}
	if stats[1].AssignedIP != "10.9.0.2" {
		t.Fatalf("b assigned ip = %q, want 10.9.0.2", stats[1].AssignedIP)
	}
	if stats[2].TxPackets != 0 || stats[2].RxPackets != 0 {
		t.Fatalf("c counted %d/%d packets, want 0/0", stats[2].TxPackets, stats[2].RxPackets)
	}
}
