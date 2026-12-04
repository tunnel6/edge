package sessionswitch

import (
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"
)

// testKeyIndexed produces distinct keys for index-based membership. testKey
// repeats one byte, so it only yields 256 distinct values.
func testKeyIndexed(i int) [32]byte {
	var k [32]byte
	for j := range k {
		k[j] = byte(i >> (8 * (j % 4)))
	}
	return k
}

// benchmarkSwitch builds a switch with n members and one established session
// from "src" to "dst" so steady-state forwarding can be measured.
func benchmarkSwitch(b *testing.B, members int) (*Switch, *net.UDPAddr, *net.UDPAddr, []byte) {
	b.Helper()
	now := time.Unix(1700000000, 0)
	sw := New(Options{MemberLimit: 2048, Clock: func() time.Time { return now }})
	keys := make([][32]byte, members)
	for i := 0; i < members; i++ {
		// i+1 keeps the first key off the all-zero value AddMember rejects.
		keys[i] = testKeyIndexed(i + 1)
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20000 + i}
		if err := sw.AddMember(Member{ID: fmt.Sprintf("m-%04d", i), PublicKey: keys[i], Endpoint: addr}); err != nil {
			b.Fatal(err)
		}
	}
	src := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20001}
	if got := sw.Handle(src, newInitiation(keys[1], 100)); got.Outcome != OutcomeForwarded {
		b.Fatalf("setup initiation = %+v", got)
	}
	if got := sw.Handle(dst, newResponse(keys[0], 200, 100)); got.Outcome != OutcomeForwarded {
		b.Fatalf("setup response = %+v", got)
	}
	return sw, src, dst, newTransport(200, "payload")
}

func BenchmarkTransportForwarding(b *testing.B) {
	sw, src, _, datagram := benchmarkSwitch(b, 128)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := sw.Handle(src, datagram); got.Outcome != OutcomeForwarded {
			b.Fatalf("result = %+v", got)
		}
	}
}

func BenchmarkMAC1ScanWarmHint(b *testing.B) {
	sw, src, _, _ := benchmarkSwitch(b, 1024)
	datagram := newInitiation(testKeyIndexed(0x81), 0x9000)
	// Prime the source hint once, then measure the cached path.
	if got := sw.Handle(src, datagram); got.Outcome != OutcomeForwarded {
		b.Fatalf("prime = %+v", got)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sw.mu.Lock()
		route, local := sw.resolveMAC1Locked(keyOf(src), datagram)
		sw.mu.Unlock()
		if route == nil || local {
			b.Fatal("hint path did not resolve")
		}
	}
}

func BenchmarkMAC1ScanWorstCase1024Members(b *testing.B) {
	sw, _, _, _ := benchmarkSwitch(b, 1024)
	datagram := newInitiation(testKeyIndexed(0x81), 0x9000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// A fresh source address per iteration defeats the hint cache, which is
		// the worst case a new member's first handshake can hit. The /8 prefix
		// keeps addresses unique for more than 16M iterations.
		src := &net.UDPAddr{IP: net.IPv4(10, byte(i>>16), byte(i>>8), byte(i)), Port: 50000}
		sw.mu.Lock()
		route, local := sw.resolveMAC1Locked(keyOf(src), datagram)
		sw.mu.Unlock()
		if route == nil || local {
			b.Fatal("mac1 scan did not resolve")
		}
	}
}

// TestCapacityMemoryFootprint measures the heap cost of a full switch so the
// M6 capacity model can size 1024-member networks without guessing.
func TestCapacityMemoryFootprint(t *testing.T) {
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	now := time.Unix(1700000000, 0)
	sw := New(Options{MemberLimit: 2048, Clock: func() time.Time { return now }})
	for i := 0; i < 1024; i++ {
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20000 + i}
		if err := sw.AddMember(Member{ID: fmt.Sprintf("m-%04d", i), PublicKey: testKeyIndexed(i + 1), Endpoint: addr}); err != nil {
			t.Fatal(err)
		}
	}
	// One in-flight handshake per destination so pending/session/hint costs are
	// included alongside the member table itself.
	src := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	for i := 1; i < 1024; i++ {
		if got := sw.Handle(src, newInitiation(testKeyIndexed(i+1), uint32(i))); got.Outcome != OutcomeForwarded {
			t.Fatalf("session %d: %+v", i, got)
		}
	}

	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	sw.mu.Lock()
	members, sessions, pending, hints := len(sw.members), len(sw.sessions), len(sw.pending), len(sw.hints)
	sw.mu.Unlock()
	delta := after.HeapAlloc - before.HeapAlloc
	t.Logf("%d members + %d sessions + %d pending + %d hints: heap +%.1f KiB (%.0f B/member)",
		members, sessions, pending, hints, float64(delta)/1024, float64(delta)/1024)
	runtime.KeepAlive(sw)
}
