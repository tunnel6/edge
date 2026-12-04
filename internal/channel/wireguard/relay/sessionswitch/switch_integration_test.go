package sessionswitch

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

// TestHundredMemberHandshakeStorm covers plan §8 integration case 3 at the
// switch layer: 100 members initiate at the same time without cross-delivery.
func TestHundredMemberHandshakeStorm(t *testing.T) {
	const initiators = 100
	now := time.Unix(1700000000, 0)
	sw := New(Options{
		MemberLimit: 1024,
		Clock:       func() time.Time { return now },
	})

	centerKey := testKey(0xF1)
	center := Member{
		ID:        "center",
		PublicKey: centerKey,
		Endpoint:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 30000},
	}
	if err := sw.AddMember(center); err != nil {
		t.Fatal(err)
	}
	sources := make([]*net.UDPAddr, initiators)
	for i := 0; i < initiators; i++ {
		// 0x80+i keeps member keys clear of the package-level fixture keys and
		// the observation key below.
		key := testKey(byte(0x80 + i))
		src := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 31000 + i}
		sources[i] = src
		if err := sw.AddMember(Member{ID: fmt.Sprintf("m-%03d", i), PublicKey: key, Endpoint: src}); err != nil {
			t.Fatal(err)
		}
	}

	results := make([]Result, initiators)
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < initiators; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = sw.Handle(sources[i], newInitiation(centerKey, uint32(0x1000+i)))
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)

	for i, got := range results {
		if got.Outcome != OutcomeForwarded || got.DstID != center.ID {
			t.Fatalf("initiator %d misdelivered: %+v", i, got)
		}
	}
	stats := sw.Stats()
	if stats.Pending != initiators || stats.Sessions != initiators || stats.Members != initiators+1 {
		t.Fatalf("tables pending=%d sessions=%d members=%d, want %d/%d/%d",
			stats.Pending, stats.Sessions, stats.Members, initiators, initiators, initiators+1)
	}
	if stats.Dropped["unknown_destination"] != 0 || stats.Arbitrated != 0 {
		t.Fatalf("storm produced drops: %+v", stats)
	}
	t.Logf("%d simultaneous handshakes in %s (%.1f µs/packet)", initiators, elapsed, float64(elapsed.Microseconds())/initiators)
}

// TestHundredMemberObservationHandshakes covers the other half of the storm: all
// members boot at once and handshake with the edge observation device.
func TestHundredMemberObservationHandshakes(t *testing.T) {
	const members = 100
	now := time.Unix(1700000000, 0)
	sw := New(Options{
		MemberLimit: 1024,
		Clock:       func() time.Time { return now },
	})
	sw.SetLocalPublicKey(keyL)
	for i := 0; i < members; i++ {
		src := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 32000 + i}
		if err := sw.AddMember(Member{ID: fmt.Sprintf("m-%03d", i), PublicKey: testKey(byte(0x80 + i)), Endpoint: src}); err != nil {
			t.Fatal(err)
		}
	}

	results := make([]Result, members)
	sources := make([]*net.UDPAddr, members)
	var wg sync.WaitGroup
	for i := 0; i < members; i++ {
		sources[i] = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 33000 + i}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = sw.Handle(sources[i], newInitiation(keyL, uint32(0x2000+i)))
		}(i)
	}
	wg.Wait()
	for i, got := range results {
		if got.Outcome != OutcomeDeliveredLocal {
			t.Fatalf("member %d observation handshake = %+v, want local", i, got)
		}
	}
	if stats := sw.Stats(); stats.Initiation != members {
		t.Fatalf("initiation = %d, want %d", stats.Initiation, members)
	}
}

// TestSwitchRestartRequiresFreshHandshake covers plan §8 integration case 11:
// after the switch restarts every session is gone and clients recover by
// re-handshaking with fresh indices.
func TestSwitchRestartRequiresFreshHandshake(t *testing.T) {
	f := newFixture(t)
	f.expectForward(addrA, newInitiation(keyB, 100), "b", addrB)
	f.expectForward(addrB, newResponse(keyA, 200, 100), "a", addrA)
	f.expectForward(addrA, newTransport(200, "before restart"), "b", addrB)

	restarted := New(Options{Clock: f.sw.clock})
	for _, member := range []Member{
		{ID: "a", PublicKey: keyA, Endpoint: addrA},
		{ID: "b", PublicKey: keyB, Endpoint: addrB},
		{ID: "c", PublicKey: keyC, Endpoint: addrC},
	} {
		if err := restarted.AddMember(member); err != nil {
			t.Fatal(err)
		}
	}

	if got := restarted.Handle(addrA, newTransport(200, "stale index")); got.Outcome != OutcomeDropped || got.Reason != "unknown_index" {
		t.Fatalf("stale index after restart = %+v, want unknown_index", got)
	}

	// Clients re-handshake with new indices and traffic resumes.
	f.sw = restarted
	if got := f.sw.Handle(addrA, newInitiation(keyB, 300)); got.Outcome != OutcomeForwarded || got.DstID != "b" {
		t.Fatalf("re-handshake = %+v", got)
	}
	if got := f.sw.Handle(addrB, newResponse(keyA, 400, 300)); got.Outcome != OutcomeForwarded || got.DstID != "a" {
		t.Fatalf("re-handshake response = %+v", got)
	}
	f.expectForward(addrA, newTransport(400, "after restart"), "b", addrB)
}

// TestSwitchesAreIsolatedPerNetwork is plan §8 integration case 10 at the
// ownership layer: one process runs one Switch per network, and tables, keys
// and counters never leak across them even when CIDRs overlap.
func TestSwitchesAreIsolatedPerNetwork(t *testing.T) {
	now := time.Unix(1700000000, 0)
	clock := func() time.Time { return now }
	netA := New(Options{Clock: clock})
	netB := New(Options{Clock: clock})
	// Both operators use the same tenant CIDR and the same member keys.
	for _, sw := range []*Switch{netA, netB} {
		if err := sw.AddMember(Member{ID: "a", PublicKey: keyA, Endpoint: addrA, AssignedIP: "10.24.0.1"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := netA.AddMember(Member{ID: "b", PublicKey: keyB, Endpoint: addrB, AssignedIP: "10.24.0.2"}); err != nil {
		t.Fatal(err)
	}

	if got := netA.Handle(addrA, newInitiation(keyB, 100)); got.Outcome != OutcomeForwarded {
		t.Fatalf("network A handshake = %+v", got)
	}
	// B is not a member of network B, so its key is unknown there.
	if got := netB.Handle(addrA, newInitiation(keyB, 100)); got.Outcome != OutcomeDropped || got.Reason != "unknown_destination" {
		t.Fatalf("network B leaked membership: %+v", got)
	}
	if statsA, statsB := netA.Stats(), netB.Stats(); statsA.Initiation != 1 || statsB.Dropped["unknown_destination"] != 1 {
		t.Fatalf("counters crossed networks: A=%+v B=%+v", statsA, statsB)
	}
}
