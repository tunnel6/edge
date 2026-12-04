package sessionswitch

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/blake2s"
)

var (
	addrA = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10001}
	addrB = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10002}
	addrC = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10003}

	keyA = testKey(0x11)
	keyB = testKey(0x22)
	keyC = testKey(0x33)
	keyL = testKey(0x44)
)

func testKey(b byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = b
	}
	return k
}

// sealMAC1 fills the mac1 field of a handshake message for the given responder.
// mac1 sits at a type-dependent offset: 116 in an initiation, 60 in a response.
func sealMAC1(msg []byte, responder [32]byte) []byte {
	off := 116
	if len(msg) == MessageResponseSize {
		off = 60
	}
	key := deriveMAC1Key(responder)
	h, _ := blake2s.New128(key[:])
	_, _ = h.Write(msg[:off])
	var out [mac1Size]byte
	h.Sum(out[:0])
	copy(msg[off:off+mac1Size], out[:])
	return msg
}

func newInitiation(responder [32]byte, senderIdx uint32) []byte {
	msg := make([]byte, MessageInitiationSize)
	binary.LittleEndian.PutUint32(msg[0:4], MessageInitiationType)
	binary.LittleEndian.PutUint32(msg[senderIndexOffset:], senderIdx)
	for i := 8; i < mac1Offset; i++ {
		msg[i] = byte(i)
	}
	return sealMAC1(msg, responder)
}

func newResponse(responder [32]byte, senderIdx, receiverIdx uint32) []byte {
	msg := make([]byte, MessageResponseSize)
	binary.LittleEndian.PutUint32(msg[0:4], MessageResponseType)
	binary.LittleEndian.PutUint32(msg[senderIndexOffset:], senderIdx)
	binary.LittleEndian.PutUint32(msg[senderIndexOffset+indexSize:], receiverIdx)
	return sealMAC1(msg, responder)
}

func newCookieReply(receiverIdx uint32) []byte {
	msg := make([]byte, MessageCookieReplySize)
	binary.LittleEndian.PutUint32(msg[0:4], MessageCookieReplyType)
	binary.LittleEndian.PutUint32(msg[senderIndexOffset:], receiverIdx)
	return msg
}

func newTransport(receiverIdx uint32, payload string) []byte {
	msg := make([]byte, MessageTransportMinSize+len(payload))
	binary.LittleEndian.PutUint32(msg[0:4], MessageTransportType)
	binary.LittleEndian.PutUint32(msg[senderIndexOffset:], receiverIdx)
	copy(msg[MessageTransportMinSize:], payload)
	return msg
}

type fixture struct {
	t   *testing.T
	sw  *Switch
	now *time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	now := time.Unix(1700000000, 0)
	sw := New(Options{Clock: func() time.Time { return now }})
	for _, m := range []Member{
		{ID: "a", PublicKey: keyA, Endpoint: addrA, AssignedIP: "10.9.0.1"},
		{ID: "b", PublicKey: keyB, Endpoint: addrB, AssignedIP: "10.9.0.2"},
		{ID: "c", PublicKey: keyC, Endpoint: addrC, AssignedIP: "10.9.0.3"},
	} {
		if err := sw.AddMember(m); err != nil {
			t.Fatalf("AddMember(%s): %v", m.ID, err)
		}
	}
	return &fixture{t: t, sw: sw, now: &now}
}

func (f *fixture) expectForward(src *net.UDPAddr, msg []byte, wantID string, wantAddr *net.UDPAddr) {
	f.t.Helper()
	got := f.sw.Handle(src, msg)
	if got.Outcome != OutcomeForwarded {
		f.t.Fatalf("outcome = %v (%s), want forwarded", got.Outcome, got.Reason)
	}
	if got.DstID != wantID {
		f.t.Fatalf("dst id = %q, want %q", got.DstID, wantID)
	}
	if got.Dst.String() != wantAddr.String() {
		f.t.Fatalf("dst = %s, want %s", got.Dst, wantAddr)
	}
}

func TestInitiationResolvedByMAC1(t *testing.T) {
	f := newFixture(t)
	f.expectForward(addrA, newInitiation(keyB, 0xAAAA), "b", addrB)
	f.expectForward(addrB, newInitiation(keyC, 0xBBBB), "c", addrC)
}

func TestUnknownDestinationIsDropped(t *testing.T) {
	f := newFixture(t)
	got := f.sw.Handle(addrA, newInitiation(testKey(0x99), 0xAAAA))
	if got.Outcome != OutcomeDropped || got.Reason != "unknown_destination" {
		t.Fatalf("got %v/%s, want dropped/unknown_destination", got.Outcome, got.Reason)
	}
	if n := f.sw.Stats().Dropped["unknown_destination"]; n != 1 {
		t.Fatalf("unknown_destination counter = %d, want 1", n)
	}
}

func TestHandshakeLearnsBothIndices(t *testing.T) {
	f := newFixture(t)
	const aIdx, bIdx = 0xAAAA, 0xBBBB

	f.expectForward(addrA, newInitiation(keyB, aIdx), "b", addrB)
	f.expectForward(addrB, newResponse(keyA, bIdx, aIdx), "a", addrA)

	// Both directions must now resolve by receiver index alone.
	f.expectForward(addrA, newTransport(bIdx, "hello"), "b", addrB)
	f.expectForward(addrB, newTransport(aIdx, "world"), "a", addrA)

	st := f.sw.Stats()
	if st.Sessions != 2 {
		t.Fatalf("sessions = %d, want 2", st.Sessions)
	}
	if st.Pending != 0 {
		t.Fatalf("pending = %d, want 0", st.Pending)
	}
	if st.Transport != 2 {
		t.Fatalf("transport counter = %d, want 2", st.Transport)
	}
}

func TestTransportWithUnknownIndexIsDropped(t *testing.T) {
	f := newFixture(t)
	got := f.sw.Handle(addrA, newTransport(0xDEAD, "x"))
	if got.Outcome != OutcomeDropped || got.Reason != "unknown_index" {
		t.Fatalf("got %v/%s, want dropped/unknown_index", got.Outcome, got.Reason)
	}
}

func TestCookieReplyReturnsToInitiator(t *testing.T) {
	f := newFixture(t)
	const aIdx = 0x1111

	f.expectForward(addrA, newInitiation(keyB, aIdx), "b", addrB)
	f.expectForward(addrB, newCookieReply(aIdx), "a", addrA)
}

func TestRekeyMovesSessionsToNewIndices(t *testing.T) {
	f := newFixture(t)
	f.expectForward(addrA, newInitiation(keyB, 0x0001), "b", addrB)
	f.expectForward(addrB, newResponse(keyA, 0x0002, 0x0001), "a", addrA)

	f.expectForward(addrA, newInitiation(keyB, 0x0003), "b", addrB)
	f.expectForward(addrB, newResponse(keyA, 0x0004, 0x0003), "a", addrA)

	f.expectForward(addrA, newTransport(0x0004, "new index"), "b", addrB)
	f.expectForward(addrB, newTransport(0x0003, "new index"), "a", addrA)

	// A response naming the retried initiation must not resurrect the old pair.
	if got := f.sw.Handle(addrB, newResponse(keyA, 0x0004, 0x0001)); got.Outcome != OutcomeDropped {
		t.Fatalf("stale response = %v, want dropped", got.Outcome)
	}
}

func TestEndpointFollowsObservationChannel(t *testing.T) {
	f := newFixture(t)
	const aIdx, bIdx = 0x0101, 0x0202

	f.expectForward(addrA, newInitiation(keyB, aIdx), "b", addrB)
	f.expectForward(addrB, newResponse(keyA, bIdx, aIdx), "a", addrA)

	roamed := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20002}
	if !f.sw.SetEndpoint("b", roamed) {
		t.Fatal("SetEndpoint(b) failed")
	}
	f.expectForward(addrA, newTransport(bIdx, "after roam"), "b", roamed)
}

func TestLocalTargetAndLocalIndex(t *testing.T) {
	f := newFixture(t)
	f.sw.SetLocalPublicKey(keyL)

	if got := f.sw.Handle(addrA, newInitiation(keyL, 0x7777)); got.Outcome != OutcomeDeliveredLocal {
		t.Fatalf("initiation to local key = %v, want local", got.Outcome)
	}

	f.sw.RegisterLocalIndex(0x8888)
	if got := f.sw.Handle(addrA, newTransport(0x8888, "keepalive")); got.Outcome != OutcomeDeliveredLocal {
		t.Fatalf("transport for local index = %v, want local", got.Outcome)
	}

	f.sw.ReleaseLocalIndex(0x8888)
	if got := f.sw.Handle(addrA, newTransport(0x8888, "keepalive")); got.Reason != "unknown_index" {
		t.Fatalf("released local index = %v/%s, want unknown_index", got.Outcome, got.Reason)
	}
}

func TestSweepExpiresPendingAndSessions(t *testing.T) {
	now := time.Unix(1700000000, 0)
	sw := New(Options{Clock: func() time.Time { return now }})
	mustAdd(t, sw, Member{ID: "a", PublicKey: keyA, Endpoint: addrA})
	mustAdd(t, sw, Member{ID: "b", PublicKey: keyB, Endpoint: addrB})

	sw.Handle(addrA, newInitiation(keyB, 0x5555))
	if st := sw.Stats(); st.Pending != 1 || st.Sessions != 1 {
		t.Fatalf("pending=%d sessions=%d, want 1/1", st.Pending, st.Sessions)
	}

	now = now.Add(DefaultPendingTTL + time.Second)
	if p, _ := sw.Sweep(); p != 1 {
		t.Fatalf("expired pending = %d, want 1", p)
	}
	if st := sw.Stats(); st.Sessions != 1 {
		t.Fatalf("sessions = %d, want 1 before session TTL", st.Sessions)
	}

	now = now.Add(DefaultSessionTTL + time.Second)
	if _, s := sw.Sweep(); s != 1 {
		t.Fatalf("expired sessions = %d, want 1", s)
	}
}

func TestArbiterSuppressesCrossedInitiation(t *testing.T) {
	f := newFixture(t)
	const aIdx, bIdx = 0x1001, 0x2002

	// a initiates first, so a owns the handshake for the pair.
	f.expectForward(addrA, newInitiation(keyB, aIdx), "b", addrB)

	got := f.sw.Handle(addrB, newInitiation(keyA, bIdx))
	if got.Outcome != OutcomeDropped || got.Reason != "initiation_arbitrated" {
		t.Fatalf("crossed initiation = %v/%s, want dropped/initiation_arbitrated", got.Outcome, got.Reason)
	}
	if n := f.sw.Stats().Arbitrated; n != 1 {
		t.Fatalf("arbitrated = %d, want 1", n)
	}
	if st := f.sw.Stats(); st.Sessions != 1 || st.Pending != 1 {
		t.Fatalf("sessions=%d pending=%d, want 1/1 (suppressed side must leave no state)", st.Sessions, st.Pending)
	}

	// Once the window has passed, the other side gets another chance: the winner
	// is evidently not completing the handshake.
	*f.now = f.now.Add(DefaultArbitrationWindow + time.Second)
	f.expectForward(addrB, newInitiation(keyA, bIdx), "a", addrA)
}

func TestArbiterFirstArrivalWins(t *testing.T) {
	f := newFixture(t)
	// The loser of the race is whoever arrives second, regardless of which key
	// is smaller: b fires first here.
	f.expectForward(addrB, newInitiation(keyA, 0x6006), "a", addrA)

	got := f.sw.Handle(addrA, newInitiation(keyB, 0x7007))
	if got.Reason != "initiation_arbitrated" {
		t.Fatalf("second initiation = %v/%s, want dropped/initiation_arbitrated", got.Outcome, got.Reason)
	}
}

func TestArbiterLetsLoserRetryAfterWindow(t *testing.T) {
	f := newFixture(t)
	f.expectForward(addrA, newInitiation(keyB, 0x1001), "b", addrB)
	if got := f.sw.Handle(addrB, newInitiation(keyA, 0x2002)); got.Reason != "initiation_arbitrated" {
		t.Fatalf("first crossing = %v/%s, want arbitrated", got.Outcome, got.Reason)
	}

	// a keeps retrying and refreshes its pending entry; that must not extend the
	// veto and starve b forever.
	*f.now = f.now.Add(5 * time.Second)
	f.expectForward(addrA, newInitiation(keyB, 0x1001), "b", addrB)
	*f.now = f.now.Add(10 * time.Millisecond)
	f.expectForward(addrB, newInitiation(keyA, 0x2002), "a", addrA)
}

func TestArbiterVetoDoesNotLeakIntoNextHandshake(t *testing.T) {
	f := newFixture(t)
	const aIdx, bIdx = 0x1001, 0x2002

	f.expectForward(addrA, newInitiation(keyB, aIdx), "b", addrB)
	if got := f.sw.Handle(addrB, newInitiation(keyA, bIdx)); got.Reason != "initiation_arbitrated" {
		t.Fatalf("first crossing = %v/%s, want arbitrated", got.Outcome, got.Reason)
	}

	// b answers a's initiation, which consumes the pending entry and its veto
	// together with it.
	f.expectForward(addrB, newResponse(keyA, bIdx, aIdx), "a", addrA)

	// A later crossing must be arbitrated again: the veto is per handshake, not a
	// permanent licence for one side to initiate over the other.
	f.expectForward(addrA, newInitiation(keyB, 0x9009), "b", addrB)
	if got := f.sw.Handle(addrB, newInitiation(keyA, 0xa00a)); got.Reason != "initiation_arbitrated" {
		t.Fatalf("second crossing = %v/%s, want arbitrated", got.Outcome, got.Reason)
	}
}

func TestArbiterLetsOneWayTrafficThrough(t *testing.T) {
	f := newFixture(t)
	// b is the non-preferred initiator, but a is not handshaking, so b must not
	// wait for a handshake that may never come.
	f.expectForward(addrB, newInitiation(keyA, 0x3003), "a", addrA)
	if n := f.sw.Stats().Arbitrated; n != 0 {
		t.Fatalf("arbitrated = %d, want 0", n)
	}
}

func TestArbiterDisabled(t *testing.T) {
	now := time.Unix(1700000000, 0)
	sw := New(Options{
		DisableArbitration: true,
		Clock:              func() time.Time { return now },
	})
	mustAdd(t, sw, Member{ID: "a", PublicKey: keyA, Endpoint: addrA})
	mustAdd(t, sw, Member{ID: "b", PublicKey: keyB, Endpoint: addrB})

	if got := sw.Handle(addrA, newInitiation(keyB, 0x4004)); got.Outcome != OutcomeForwarded {
		t.Fatalf("a->b = %v, want forwarded", got.Outcome)
	}
	if got := sw.Handle(addrB, newInitiation(keyA, 0x5005)); got.Outcome != OutcomeForwarded {
		t.Fatalf("b->a = %v/%s, want forwarded with arbitration disabled", got.Outcome, got.Reason)
	}
}

func TestMemberBookkeeping(t *testing.T) {
	sw := New(Options{MemberLimit: 2})
	mustAdd(t, sw, Member{ID: "a", PublicKey: keyA, Endpoint: addrA})
	mustAdd(t, sw, Member{ID: "b", PublicKey: keyB, Endpoint: addrB})

	if err := sw.AddMember(Member{ID: "c", PublicKey: keyC, Endpoint: addrC}); err != ErrMemberLimit {
		t.Fatalf("add beyond limit = %v, want ErrMemberLimit", err)
	}
	if err := sw.AddMember(Member{ID: "a2", PublicKey: keyA, Endpoint: addrC}); err != ErrDuplicateKey {
		t.Fatalf("duplicate key = %v, want ErrDuplicateKey", err)
	}
	if err := sw.AddMember(Member{ID: "a", PublicKey: keyC, Endpoint: addrC}); err != ErrDuplicateID {
		t.Fatalf("duplicate id = %v, want ErrDuplicateID", err)
	}

	sw.Handle(addrA, newInitiation(keyB, 1))
	sw.RemoveMember("b")
	if st := sw.Stats(); st.Pending != 0 || st.Sessions != 0 || st.Members != 1 {
		t.Fatalf("after remove: pending=%d sessions=%d members=%d, want 0/0/1", st.Pending, st.Sessions, st.Members)
	}
}

func TestSelfTargetIsDropped(t *testing.T) {
	f := newFixture(t)
	got := f.sw.Handle(addrA, newInitiation(keyA, 0x1234))
	if got.Outcome != OutcomeDropped || got.Reason != "self_target" {
		t.Fatalf("got %v/%s, want dropped/self_target", got.Outcome, got.Reason)
	}
}

func TestMalformedDatagrams(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		name string
		msg  []byte
		want string
	}{
		{"empty", nil, "malformed"},
		{"short_type", []byte{1, 0}, "malformed"},
		{"short_initiation", func() []byte {
			b := make([]byte, 100)
			binary.LittleEndian.PutUint32(b[0:4], MessageInitiationType)
			return b
		}(), "malformed_initiation"},
		{"short_transport", func() []byte {
			b := make([]byte, 16)
			binary.LittleEndian.PutUint32(b[0:4], MessageTransportType)
			return b
		}(), "malformed_transport"},
		{"unknown_type", func() []byte {
			b := make([]byte, 64)
			binary.LittleEndian.PutUint32(b[0:4], 9)
			return b
		}(), "unknown_type"},
	} {
		got := f.sw.Handle(addrA, tc.msg)
		if got.Reason != tc.want {
			t.Fatalf("%s: reason = %q, want %q", tc.name, got.Reason, tc.want)
		}
	}
}

func TestUnknownSourceStillForwards(t *testing.T) {
	f := newFixture(t)
	unknown := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 30001}
	const aIdx, bIdx = 0x0A0A, 0x0B0B

	got := f.sw.Handle(unknown, newInitiation(keyB, aIdx))
	if got.Outcome != OutcomeForwarded || got.DstID != "b" {
		t.Fatalf("got %v/%s, want forwarded to b", got.Outcome, got.DstID)
	}
	f.expectForward(addrB, newResponse(keyA, bIdx, aIdx), "", unknown)
	f.expectForward(unknown, newTransport(bIdx, "restored"), "b", addrB)
}

func mustAdd(t *testing.T, sw *Switch, m Member) {
	t.Helper()
	if err := sw.AddMember(m); err != nil {
		t.Fatalf("AddMember(%s): %v", m.ID, err)
	}
}

func benchSwitch() (*Switch, [32]byte) {
	sw := New(Options{})
	var first [32]byte
	for i := 0; i < 128; i++ {
		var k [32]byte
		k[0], k[1] = byte(i), 0x5A
		if i == 0 {
			first = k
		}
		_ = sw.AddMember(Member{ID: "m" + itoa(i), PublicKey: k, Endpoint: addrA})
	}
	return sw, first
}

// BenchmarkHandleInitiationCold measures the worst case: an unknown responder
// forces a mac1 scan over every member.
func BenchmarkHandleInitiationCold(b *testing.B) {
	sw, _ := benchSwitch()
	msg := newInitiation(testKey(0xFF), 1)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sw.Handle(addrA, msg)
	}
}

// BenchmarkHandleInitiationHinted measures the common case: a member rekeys
// from the address it already used.
func BenchmarkHandleInitiationHinted(b *testing.B) {
	sw, target := benchSwitch()
	msg := newInitiation(target, 1)
	sw.Handle(addrA, msg)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sw.Handle(addrA, msg)
	}
}

func BenchmarkHandleTransport(b *testing.B) {
	sw := New(Options{})
	_ = sw.AddMember(Member{ID: "a", PublicKey: keyA, Endpoint: addrA})
	_ = sw.AddMember(Member{ID: "b", PublicKey: keyB, Endpoint: addrB})
	sw.Handle(addrA, newInitiation(keyB, 1))
	sw.Handle(addrB, newResponse(keyA, 2, 1))
	msg := newTransport(2, "payload")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sw.Handle(addrA, msg)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [8]byte
	n := len(buf)
	for i > 0 {
		n--
		buf[n] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[n:])
}
