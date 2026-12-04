package sessionswitch

import (
	"net"
	"testing"
	"time"
)

// TestDispatchMatrix walks the plan §8 unit-acceptance matrix: every WireGuard
// message type against the switch table states that change its decision.
func TestDispatchMatrix(t *testing.T) {
	t.Run("initiation", func(t *testing.T) {
		t.Run("empty switch drops unknown destination", func(t *testing.T) {
			sw := newTestSwitch()
			got := sw.Handle(addrA, newInitiation(keyB, 1))
			expectDrop(t, got, "unknown_destination")
		})

		t.Run("member without endpoint is unreachable", func(t *testing.T) {
			sw := newTestSwitch()
			if err := sw.AddMember(Member{ID: "b", PublicKey: keyB}); err != nil {
				t.Fatal(err)
			}
			got := sw.Handle(addrA, newInitiation(keyB, 1))
			expectDrop(t, got, "destination_without_endpoint")
		})

		t.Run("unknown source still forwards by mac1", func(t *testing.T) {
			f := newFixture(t)
			unknown := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 19999}
			f.expectForward(unknown, newInitiation(keyB, 1), "b", addrB)
		})

		t.Run("self target is dropped", func(t *testing.T) {
			f := newFixture(t)
			got := f.sw.Handle(addrA, newInitiation(keyA, 1))
			expectDrop(t, got, "self_target")
		})

		t.Run("edge observation key is delivered locally", func(t *testing.T) {
			sw := newTestSwitch()
			sw.SetLocalPublicKey(keyL)
			got := sw.Handle(addrA, newInitiation(keyL, 1))
			if got.Outcome != OutcomeDeliveredLocal {
				t.Fatalf("outcome = %v (%s), want local", got.Outcome, got.Reason)
			}
		})

		t.Run("registered local index is delivered locally before mac1", func(t *testing.T) {
			f := newFixture(t)
			f.sw.SetLocalPublicKey(keyL)
			f.sw.RegisterLocalIndex(7)
			got := f.sw.Handle(addrA, newInitiation(keyB, 7))
			if got.Outcome != OutcomeDeliveredLocal {
				t.Fatalf("outcome = %v (%s), want local", got.Outcome, got.Reason)
			}
		})

		t.Run("opposite pending handshake arbitrates the later initiation", func(t *testing.T) {
			f := newFixture(t)
			f.expectForward(addrA, newInitiation(keyB, 100), "b", addrB)
			got := f.sw.Handle(addrB, newInitiation(keyA, 200))
			expectDrop(t, got, "initiation_arbitrated")
			if stats := f.sw.Stats(); stats.Arbitrated != 1 {
				t.Fatalf("arbitrated = %d, want 1", stats.Arbitrated)
			}
		})

		t.Run("retry of the same handshake replaces the pending entry", func(t *testing.T) {
			f := newFixture(t)
			f.expectForward(addrA, newInitiation(keyB, 100), "b", addrB)
			f.expectForward(addrA, newInitiation(keyB, 100), "b", addrB)
			if pending := f.sw.Stats().Pending; pending != 1 {
				t.Fatalf("pending = %d, want 1", pending)
			}
		})
	})

	t.Run("response", func(t *testing.T) {
		t.Run("empty switch drops unknown receiver index", func(t *testing.T) {
			sw := newTestSwitch()
			got := sw.Handle(addrB, newResponse(keyA, 200, 100))
			expectDrop(t, got, "unknown_index")
		})

		t.Run("pending handshake learns both indices", func(t *testing.T) {
			f := newFixture(t)
			f.expectForward(addrA, newInitiation(keyB, 100), "b", addrB)
			f.expectForward(addrB, newResponse(keyA, 200, 100), "a", addrA)
			stats := f.sw.Stats()
			if stats.Pending != 0 || stats.Sessions != 2 {
				t.Fatalf("pending/sessions = %d/%d, want 0/2", stats.Pending, stats.Sessions)
			}
		})

		t.Run("local receiver index is delivered locally", func(t *testing.T) {
			sw := newTestSwitch()
			sw.SetLocalPublicKey(keyL)
			sw.RegisterLocalIndex(9)
			got := sw.Handle(addrB, newResponse(keyA, 200, 9))
			if got.Outcome != OutcomeDeliveredLocal {
				t.Fatalf("outcome = %v (%s), want local", got.Outcome, got.Reason)
			}
		})

		t.Run("expired pending handshake answers unknown index", func(t *testing.T) {
			f := newFixture(t)
			f.expectForward(addrA, newInitiation(keyB, 100), "b", addrB)
			advance(f, DefaultPendingTTL+time.Second)
			f.sw.Sweep()
			got := f.sw.Handle(addrB, newResponse(keyA, 200, 100))
			expectDrop(t, got, "unknown_index")
		})
	})

	t.Run("cookie reply", func(t *testing.T) {
		t.Run("empty switch drops unknown index", func(t *testing.T) {
			sw := newTestSwitch()
			got := sw.Handle(addrB, newCookieReply(100))
			expectDrop(t, got, "unknown_index")
		})

		t.Run("session routes the cookie back to the initiator", func(t *testing.T) {
			f := newFixture(t)
			f.expectForward(addrA, newInitiation(keyB, 100), "b", addrB)
			got := f.sw.Handle(addrB, newCookieReply(100))
			if got.Outcome != OutcomeForwarded || got.DstID != "a" || got.Dst.String() != addrA.String() {
				t.Fatalf("result = %+v, want forwarded to a(%s)", got, addrA)
			}
		})

		t.Run("local index is delivered locally", func(t *testing.T) {
			sw := newTestSwitch()
			sw.SetLocalPublicKey(keyL)
			sw.RegisterLocalIndex(9)
			got := sw.Handle(addrA, newCookieReply(9))
			if got.Outcome != OutcomeDeliveredLocal {
				t.Fatalf("outcome = %v (%s), want local", got.Outcome, got.Reason)
			}
		})
	})

	t.Run("transport", func(t *testing.T) {
		t.Run("empty switch drops unknown index", func(t *testing.T) {
			sw := newTestSwitch()
			got := sw.Handle(addrA, newTransport(200, "x"))
			expectDrop(t, got, "unknown_index")
		})

		t.Run("established session forwards to the index owner", func(t *testing.T) {
			f := newFixture(t)
			f.expectForward(addrA, newInitiation(keyB, 100), "b", addrB)
			f.expectForward(addrB, newResponse(keyA, 200, 100), "a", addrA)
			f.expectForward(addrA, newTransport(200, "payload"), "b", addrB)
			f.expectForward(addrB, newTransport(100, "reply"), "a", addrA)
		})

		t.Run("local index is delivered locally", func(t *testing.T) {
			sw := newTestSwitch()
			sw.SetLocalPublicKey(keyL)
			sw.RegisterLocalIndex(9)
			got := sw.Handle(addrA, newTransport(9, "x"))
			if got.Outcome != OutcomeDeliveredLocal {
				t.Fatalf("outcome = %v (%s), want local", got.Outcome, got.Reason)
			}
		})

		t.Run("expired session drops the packet", func(t *testing.T) {
			f := newFixture(t)
			f.expectForward(addrA, newInitiation(keyB, 100), "b", addrB)
			f.expectForward(addrB, newResponse(keyA, 200, 100), "a", addrA)
			advance(f, DefaultSessionTTL+time.Second)
			f.sw.Sweep()
			got := f.sw.Handle(addrA, newTransport(200, "late"))
			expectDrop(t, got, "unknown_index")
		})
	})
}

// TestIndexReuseAfterAging proves a reclaimed index belongs to the newest
// handshake instead of the stale owner.
func TestIndexReuseAfterAging(t *testing.T) {
	f := newFixture(t)
	f.expectForward(addrA, newInitiation(keyB, 0x1234), "b", addrB)
	f.expectForward(addrB, newResponse(keyA, 0x5678, 0x1234), "a", addrA)

	advance(f, DefaultSessionTTL+time.Second)
	f.sw.Sweep()

	// C reuses A's index after the stale session expiries.
	f.expectForward(addrC, newInitiation(keyB, 0x1234), "b", addrB)
	f.expectForward(addrB, newResponse(keyC, 0x9abc, 0x1234), "c", addrC)
	f.expectForward(addrB, newTransport(0x1234, "to the new owner"), "c", addrC)
}

func TestStatsCountAllMessageTypes(t *testing.T) {
	f := newFixture(t)
	f.expectForward(addrA, newInitiation(keyB, 100), "b", addrB)
	f.expectForward(addrB, newResponse(keyA, 200, 100), "a", addrA)
	f.expectForward(addrA, newTransport(200, "data"), "b", addrB)
	_ = f.sw.Handle(addrB, newCookieReply(100))
	_ = f.sw.Handle(addrA, []byte{0xff, 0xff, 0xff, 0xff})

	stats := f.sw.Stats()
	if stats.Initiation != 1 || stats.Response != 1 || stats.Transport != 1 || stats.Cookie != 1 {
		t.Fatalf("type counters = %+v", stats)
	}
	if stats.Dropped["unknown_type"] != 1 {
		t.Fatalf("dropped = %v", stats.Dropped)
	}
}

func newTestSwitch() *Switch {
	now := time.Unix(1700000000, 0)
	return New(Options{Clock: func() time.Time { return now }})
}

func advance(f *fixture, d time.Duration) {
	*f.now = f.now.Add(d)
}

func expectDrop(t *testing.T, got Result, reason string) {
	t.Helper()
	if got.Outcome != OutcomeDropped || got.Reason != reason {
		t.Fatalf("result = %+v, want dropped(%s)", got, reason)
	}
}
