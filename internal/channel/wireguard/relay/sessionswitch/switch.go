// Package sessionswitch implements the edge side of the session-switch relay.
//
// A session switch forwards WireGuard datagrams between the members of one
// network without ever holding that network's private key. During a handshake
// the destination is resolved from the responder's mac1 field; afterwards it is
// resolved from the receiver index carried by the packet. The edge therefore
// needs no kernel interface, no route and no netfilter rule: it is a switch,
// not an L3 hop.
//
// The switch never learns transport endpoints from data packets. Endpoints are
// owned by the observation channel, which is the only component that sees a
// member's real source address after a validated handshake. This keeps a
// spoofed transport packet from redirecting a session.
//
// The switch also arbitrates who may start a handshake: two peers that initiate
// at the same moment leave one direction unable to decrypt until the next rekey,
// because WireGuard rotates the keypair the other side is already using. A
// deterministic winner per pair removes that window; see
// shouldSuppressInitiationLocked.
package sessionswitch

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/blake2s"
)

// WireGuard wire format constants the switch has to know about.
const (
	// MessageInitiationType starts a handshake.
	MessageInitiationType = 1
	// MessageResponseType answers an initiation.
	MessageResponseType = 2
	// MessageCookieReplyType carries a mac2 cookie under load.
	MessageCookieReplyType = 3
	// MessageTransportType carries an encrypted payload.
	MessageTransportType = 4

	// MessageInitiationSize is the fixed size of a handshake initiation.
	MessageInitiationSize = 148
	// MessageResponseSize is the fixed size of a handshake response.
	MessageResponseSize = 92
	// MessageCookieReplySize is the fixed size of a cookie reply.
	MessageCookieReplySize = 80
	// MessageTransportMinSize is a transport header plus the Poly1305 tag; the
	// plaintext may be empty.
	MessageTransportMinSize = 32

	// senderIndexOffset is sender_index in type 1/2 and receiver_index in 2/3/4.
	senderIndexOffset = 4
	indexSize         = 4

	// mac1Offset is where mac1 starts in a handshake initiation; it is the only
	// message type whose mac1 the switch verifies. Response messages carry it at
	// offset 60 and cookie replies at 64.
	mac1Offset = 116
	mac1Size   = 16

	// mac1Label is the WireGuard construction label for the mac1 key.
	mac1Label = "mac1----"
)

// Default table lifetimes.
const (
	// DefaultPendingTTL bounds how long an unanswered initiation is remembered.
	// WireGuard retries every 5s, so 30s covers several retries.
	DefaultPendingTTL = 30 * time.Second
	// DefaultSessionTTL matches WireGuard's REJECT_AFTER_TIME. An entry older
	// than that can only forward packets the peer would drop anyway.
	DefaultSessionTTL = 180 * time.Second
	// DefaultArbitrationWindow bounds how long the losing side of a crossed
	// handshake stays suppressed. It only has to cover the round trip of the
	// winning initiation, so a few seconds is plenty; a longer window would delay
	// one-way traffic whose peer happened to try and give up.
	DefaultArbitrationWindow = 3 * time.Second
)

// DefaultMemberLimit caps how many members one switch resolves per handshake.
const DefaultMemberLimit = 128

// Errors returned by switch configuration calls.
var (
	// ErrDuplicateKey is returned when two members share a public key.
	ErrDuplicateKey = errors.New("sessionswitch: duplicate public key")
	// ErrDuplicateID is returned when two members share an ID.
	ErrDuplicateID = errors.New("sessionswitch: duplicate member id")
	// ErrMemberLimit is returned when the member limit is reached.
	ErrMemberLimit = errors.New("sessionswitch: member limit reached")
	// ErrZeroKey is returned for an all-zero public key.
	ErrZeroKey = errors.New("sessionswitch: zero public key")
)

// Outcome classifies how an inbound datagram was handled.
type Outcome uint8

const (
	// OutcomeDropped means the datagram was not forwarded anywhere.
	OutcomeDropped Outcome = iota
	// OutcomeForwarded means the datagram must be written to Result.Dst.
	OutcomeForwarded
	// OutcomeDeliveredLocal means the datagram belongs to the edge's own
	// observation peer and must be fed to the local WireGuard device.
	OutcomeDeliveredLocal
)

func (o Outcome) String() string {
	switch o {
	case OutcomeForwarded:
		return "forwarded"
	case OutcomeDeliveredLocal:
		return "local"
	default:
		return "dropped"
	}
}

// Result is the decision taken for one inbound datagram.
type Result struct {
	Outcome Outcome
	// DstID is the member the datagram was forwarded to.
	DstID string
	// Dst is the address the datagram must be written to.
	Dst *net.UDPAddr
	// Reason is a stable drop label, also used as a stats key.
	Reason string
}

// Member is one WireGuard peer of the network.
type Member struct {
	// ID is the caller's identifier for the peer.
	ID string
	// PublicKey is the peer's static WireGuard public key.
	PublicKey [32]byte
	// Endpoint is the transport address the peer is currently reachable at.
	// It is maintained by the observation channel and may be nil until the
	// channel reports the peer for the first time; such a member can resolve a
	// handshake but nothing is forwarded to it yet.
	Endpoint *net.UDPAddr
	// AssignedIP is the peer's address inside the network CIDR. It is only used
	// to key traffic counters and rate limits, never for routing.
	AssignedIP string
}

// Options configures a Switch.
type Options struct {
	// MemberLimit caps the number of members. Zero means DefaultMemberLimit.
	MemberLimit int
	// PendingTTL overrides DefaultPendingTTL.
	PendingTTL time.Duration
	// SessionTTL overrides DefaultSessionTTL.
	SessionTTL time.Duration
	// ArbitrationWindow overrides DefaultArbitrationWindow.
	ArbitrationWindow time.Duration
	// DisableArbitration lets both sides of a pair initiate at once. Only useful
	// for reproducing the crossed-handshake failure mode.
	DisableArbitration bool
	// Clock overrides time.Now.
	Clock func() time.Time
}

// Stats is a point-in-time copy of the switch counters.
type Stats struct {
	Initiation uint64
	Response   uint64
	Cookie     uint64
	Transport  uint64
	Dropped    map[string]uint64
	// Arbitrated counts initiations suppressed because the pair was already
	// handshaking in the preferred direction. It is normal traffic, not an error,
	// so it is kept out of Dropped.
	Arbitrated uint64
	Sessions   int
	Pending    int
	Members    int
}

type route struct {
	id   string
	pub  [32]byte
	ep   *net.UDPAddr
	ip   string
	mac1 *mac1Verifier // bound to pub, reused under the switch lock
	// limiter caps egress towards this member. Nil means unlimited.
	limiter *bucket
	stats   memberCounters
}

// memberCounters are per-member traffic counters, guarded by the switch lock.
type memberCounters struct {
	txBytes, txPackets uint64
	rxBytes, rxPackets uint64
	dropped            uint64
}

// addrKey is a comparable form of net.UDPAddr, so lookups do not allocate.
type addrKey struct {
	ip   [16]byte
	port uint16
	zone string
}

func keyOf(a *net.UDPAddr) addrKey {
	var k addrKey
	if a == nil {
		return k
	}
	copy(k.ip[:], a.IP.To16())
	k.port = uint16(a.Port)
	k.zone = a.Zone
	return k
}

// hint remembers the last successful mac1 resolution per source address, so a
// rekey from an unchanged address costs one hash instead of one per member.
type hint struct {
	r     *route
	local bool
}

// pending records an initiation that has not been answered yet.
type pending struct {
	from     *route // nil when the source address belongs to no member
	fromAddr *net.UDPAddr
	to       *route
	added    time.Time
	// vetoed is set once this handshake suppressed one initiation from the
	// opposite direction, so a peer that never completes cannot starve the other
	// side: its next retry is forwarded even while this entry is still alive.
	vetoed bool
}

// session maps one member's local index to the peer that must receive it.
type session struct {
	owner     *route // nil when the sender was unknown
	ownerAddr *net.UDPAddr
	peer      *route
	seen      time.Time
}

// Switch routes WireGuard datagrams for one network.
type Switch struct {
	mu sync.Mutex

	members map[string]*route
	byKey   map[[32]byte]*route
	byAddr  map[addrKey]*route
	hints   map[addrKey]hint
	limit   int

	pending  map[uint32]*pending
	sessions map[uint32]*session

	localKey  *mac1Verifier // mac1 verifier of the observation peer
	hasLocal  bool
	localIDXs map[uint32]struct{}

	pendingTTL      time.Duration
	sessionTTL      time.Duration
	arbitrateWindow time.Duration // zero disables arbitration
	clock           func() time.Time

	counters struct {
		initiation uint64
		response   uint64
		cookie     uint64
		transport  uint64
		arbitrated uint64
	}
	dropped map[string]uint64
}

// New builds an empty switch.
func New(opts Options) *Switch {
	s := &Switch{
		members:    make(map[string]*route),
		byKey:      make(map[[32]byte]*route),
		byAddr:     make(map[addrKey]*route),
		hints:      make(map[addrKey]hint),
		limit:      opts.MemberLimit,
		pending:    make(map[uint32]*pending),
		sessions:   make(map[uint32]*session),
		localIDXs:  make(map[uint32]struct{}),
		pendingTTL: opts.PendingTTL,
		sessionTTL: opts.SessionTTL,
		clock:      opts.Clock,
		dropped:    make(map[string]uint64),
	}
	if !opts.DisableArbitration {
		s.arbitrateWindow = opts.ArbitrationWindow
		if s.arbitrateWindow <= 0 {
			s.arbitrateWindow = DefaultArbitrationWindow
		}
	}
	if s.limit <= 0 {
		s.limit = DefaultMemberLimit
	}
	if s.pendingTTL <= 0 {
		s.pendingTTL = DefaultPendingTTL
	}
	if s.sessionTTL <= 0 {
		s.sessionTTL = DefaultSessionTTL
	}
	if s.clock == nil {
		s.clock = time.Now
	}
	return s
}

// AddMember registers a peer. The returned error leaves the switch unchanged.
func (s *Switch) AddMember(m Member) error {
	if m.PublicKey == ([32]byte{}) {
		return ErrZeroKey
	}
	ep := cloneAddr(m.Endpoint)

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.members[m.ID]; ok {
		return ErrDuplicateID
	}
	if _, ok := s.byKey[m.PublicKey]; ok {
		return ErrDuplicateKey
	}
	if len(s.members) >= s.limit {
		return ErrMemberLimit
	}
	r := &route{id: m.ID, pub: m.PublicKey, ep: ep, ip: m.AssignedIP, mac1: newMAC1Verifier(m.PublicKey)}
	s.members[m.ID] = r
	s.byKey[m.PublicKey] = r
	if ep != nil {
		s.byAddr[keyOf(ep)] = r
	}
	return nil
}

// RemoveMember forgets a peer and every session and pending handshake that
// refers to it.
func (s *Switch) RemoveMember(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	r, ok := s.members[id]
	if !ok {
		return
	}
	delete(s.members, id)
	delete(s.byKey, r.pub)
	if cur, ok := s.byAddr[keyOf(r.ep)]; ok && cur == r {
		delete(s.byAddr, keyOf(r.ep))
	}
	for k, h := range s.hints {
		if h.r == r {
			delete(s.hints, k)
		}
	}
	for idx, p := range s.pending {
		if p.from == r || p.to == r {
			delete(s.pending, idx)
		}
	}
	for idx, sess := range s.sessions {
		if sess.owner == r || sess.peer == r {
			delete(s.sessions, idx)
		}
	}
}

// SetAssignedIP updates the address used to key this member's counters and
// stats rows. It does not affect routing.
func (s *Switch) SetAssignedIP(id, ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	r, ok := s.members[id]
	if !ok {
		return false
	}
	r.ip = ip
	return true
}

// SetEndpoint updates a member's observed transport address.
func (s *Switch) SetEndpoint(id string, ep *net.UDPAddr) bool {
	if ep == nil {
		return false
	}
	next := cloneAddr(ep)

	s.mu.Lock()
	defer s.mu.Unlock()

	r, ok := s.members[id]
	if !ok {
		return false
	}
	if cur, ok := s.byAddr[keyOf(r.ep)]; ok && cur == r {
		delete(s.byAddr, keyOf(r.ep))
	}
	r.ep = next
	s.byAddr[keyOf(next)] = r
	return true
}

// SetLocalPublicKey installs the edge's own observation key. Datagrams whose
// mac1 is produced by this key are reported as OutcomeDeliveredLocal.
func (s *Switch) SetLocalPublicKey(pub [32]byte) {
	var local *mac1Verifier
	if pub != ([32]byte{}) {
		local = newMAC1Verifier(pub)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.localKey = local
	s.hasLocal = local != nil
	clear(s.hints)
}

// RegisterLocalIndex records one of the observation device's local indices.
func (s *Switch) RegisterLocalIndex(idx uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.localIDXs[idx] = struct{}{}
}

// ReleaseLocalIndex forgets a local index once the observation device dropped
// the session.
func (s *Switch) ReleaseLocalIndex(idx uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.localIDXs, idx)
}

// NoteLocalOutbound learns indices from datagrams sent by the local observation
// device so that replies carrying them are delivered back to it.
func (s *Switch) NoteLocalOutbound(datagram []byte) {
	if len(datagram) < senderIndexOffset+indexSize {
		return
	}
	switch binary.LittleEndian.Uint32(datagram[0:4]) {
	case MessageInitiationType, MessageResponseType:
		s.RegisterLocalIndex(binary.LittleEndian.Uint32(datagram[senderIndexOffset:]))
	}
}

// Handle decides what to do with one inbound datagram.
func (s *Switch) Handle(src *net.UDPAddr, datagram []byte) Result {
	return s.handleAt(src, datagram, s.clock())
}

func (s *Switch) handleAt(src *net.UDPAddr, datagram []byte, now time.Time) Result {
	if len(datagram) < 4 {
		return s.drop("malformed")
	}
	switch binary.LittleEndian.Uint32(datagram[0:4]) {
	case MessageInitiationType:
		if len(datagram) != MessageInitiationSize {
			return s.drop("malformed_initiation")
		}
		return s.handleInitiation(src, datagram, now)
	case MessageResponseType:
		if len(datagram) != MessageResponseSize {
			return s.drop("malformed_response")
		}
		return s.handleResponse(datagram, now)
	case MessageCookieReplyType:
		if len(datagram) != MessageCookieReplySize {
			return s.drop("malformed_cookie")
		}
		return s.handleCookieReply(datagram, now)
	case MessageTransportType:
		if len(datagram) < MessageTransportMinSize {
			return s.drop("malformed_transport")
		}
		return s.handleTransport(datagram, now)
	default:
		return s.drop("unknown_type")
	}
}

func (s *Switch) handleInitiation(src *net.UDPAddr, datagram []byte, now time.Time) Result {
	senderIdx := binary.LittleEndian.Uint32(datagram[senderIndexOffset:])

	s.mu.Lock()
	defer s.mu.Unlock()

	s.counters.initiation++

	if _, ok := s.localIDXs[senderIdx]; ok {
		return Result{Outcome: OutcomeDeliveredLocal}
	}

	to, toLocal := s.resolveMAC1Locked(keyOf(src), datagram)
	if toLocal {
		return Result{Outcome: OutcomeDeliveredLocal}
	}
	if to == nil {
		return s.dropLocked("unknown_destination")
	}
	if to.ep == nil {
		return s.dropLocked("destination_without_endpoint")
	}
	from := s.byAddr[keyOf(src)]
	if from == to {
		return s.dropLocked("self_target")
	}
	if from != nil && s.shouldSuppressInitiationLocked(from, to, now) {
		s.counters.arbitrated++
		return Result{Outcome: OutcomeDropped, Reason: "initiation_arbitrated"}
	}

	// A retry of the same handshake replaces the entry but keeps its veto, so a
	// peer that keeps re-initiating cannot consume the opposite side's chances
	var vetoed bool
	if prev := s.pending[senderIdx]; prev != nil && prev.from == from && prev.to == to {
		vetoed = prev.vetoed
	}
	s.pending[senderIdx] = &pending{
		from:     from,
		fromAddr: cloneAddr(src),
		to:       to,
		added:    now,
		vetoed:   vetoed,
	}
	s.sessions[senderIdx] = &session{
		owner:     from,
		ownerAddr: cloneAddr(src),
		peer:      to,
		seen:      now,
	}
	return Result{Outcome: OutcomeForwarded, DstID: to.id, Dst: to.ep}
}

func (s *Switch) handleResponse(datagram []byte, now time.Time) Result {
	senderIdx := binary.LittleEndian.Uint32(datagram[senderIndexOffset:])
	receiverIdx := binary.LittleEndian.Uint32(datagram[senderIndexOffset+indexSize:])

	s.mu.Lock()
	defer s.mu.Unlock()

	s.counters.response++

	if _, ok := s.localIDXs[receiverIdx]; ok {
		return Result{Outcome: OutcomeDeliveredLocal}
	}

	p := s.pending[receiverIdx]
	if p == nil {
		return s.dropLocked("unknown_index")
	}
	if p.to.ep == nil {
		return s.dropLocked("destination_without_endpoint")
	}

	// The responder now owns senderIdx; the initiator keeps receiverIdx.
	s.sessions[senderIdx] = &session{owner: p.to, ownerAddr: p.to.ep, peer: p.from, seen: now}
	s.sessions[receiverIdx] = &session{owner: p.from, ownerAddr: p.fromAddr, peer: p.to, seen: now}
	delete(s.pending, receiverIdx)

	// The responder's source address is authoritative only for the observation
	// channel, so the response always goes back where the initiation came from.
	return Result{Outcome: OutcomeForwarded, DstID: p.fromID(), Dst: s.addrOfLocked(p.from, p.fromAddr)}
}

func (s *Switch) handleCookieReply(datagram []byte, now time.Time) Result {
	receiverIdx := binary.LittleEndian.Uint32(datagram[senderIndexOffset:])

	s.mu.Lock()
	defer s.mu.Unlock()

	s.counters.cookie++

	if _, ok := s.localIDXs[receiverIdx]; ok {
		return Result{Outcome: OutcomeDeliveredLocal}
	}
	sess := s.sessions[receiverIdx]
	if sess == nil {
		return s.dropLocked("unknown_index")
	}
	sess.seen = now
	dst := s.addrOfLocked(sess.owner, sess.ownerAddr)
	if dst == nil {
		return s.dropLocked("destination_without_endpoint")
	}
	return Result{Outcome: OutcomeForwarded, DstID: sess.ownerID(), Dst: dst}
}

func (s *Switch) handleTransport(datagram []byte, now time.Time) Result {
	receiverIdx := binary.LittleEndian.Uint32(datagram[senderIndexOffset:])

	s.mu.Lock()
	defer s.mu.Unlock()

	s.counters.transport++

	if _, ok := s.localIDXs[receiverIdx]; ok {
		return Result{Outcome: OutcomeDeliveredLocal}
	}
	sess := s.sessions[receiverIdx]
	if sess == nil {
		return s.dropLocked("unknown_index")
	}
	sess.seen = now
	dst := s.addrOfLocked(sess.owner, sess.ownerAddr)
	if dst == nil {
		return s.dropLocked("destination_without_endpoint")
	}
	if sess.peer != nil {
		sess.peer.stats.txPackets++
		sess.peer.stats.txBytes += uint64(len(datagram))
	}
	if sess.owner != nil {
		if !sess.owner.limiter.allow(len(datagram), now) {
			sess.owner.stats.dropped++
			return s.dropLocked("ratelimit")
		}
		sess.owner.stats.rxPackets++
		sess.owner.stats.rxBytes += uint64(len(datagram))
	}
	return Result{Outcome: OutcomeForwarded, DstID: sess.ownerID(), Dst: dst}
}

// shouldSuppressInitiationLocked reports whether an initiation from -> to has to
// be dropped because the pair is already handshaking the other way.
//
// WireGuard answers a crossed handshake by creating a second keypair on both
// sides; whichever side rotates last wins, and the loser keeps encrypting with a
// key the peer has already discarded. That direction stays dark until
// REKEY_AFTER_TIME, which measured 5.2s at best and more than 14s in observed
// runs. The same run without a switch in the path stalls identically, so it is a
// property of the protocol, not of this code - but a relay makes every peer
// directly reachable, so simultaneous initiations are far more likely here than
// behind NAT.
//
// The rule is first-come-first-served: while an initiation of the opposite
// direction is unanswered, the later one is dropped. Both sides cannot initiate
// at once when every datagram passes through one switch, so the pair converges
// on a single handshake. The suppressed side keeps retrying every REKEY_TIMEOUT
// and by then is the responder of a working session, which lets its staged
// packets out immediately.
//
// One veto per handshake keeps a peer that never completes its initiation from
// starving the other side indefinitely.
func (s *Switch) shouldSuppressInitiationLocked(from, to *route, now time.Time) bool {
	if s.arbitrateWindow == 0 {
		return false
	}
	for _, p := range s.pending {
		if p.from == to && p.to == from && !p.vetoed && now.Sub(p.added) <= s.arbitrateWindow {
			p.vetoed = true
			return true
		}
	}
	return false
}

// Sweep drops expired pending handshakes and sessions.
func (s *Switch) Sweep() (pending, sessions int) {
	return s.sweepAt(s.clock())
}

func (s *Switch) sweepAt(now time.Time) (pending, sessions int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for idx, p := range s.pending {
		if now.Sub(p.added) > s.pendingTTL {
			delete(s.pending, idx)
			pending++
		}
	}
	for idx, sess := range s.sessions {
		if now.Sub(sess.seen) > s.sessionTTL {
			delete(s.sessions, idx)
			sessions++
		}
	}
	return pending, sessions
}

// Stats returns a snapshot of the counters.
func (s *Switch) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := Stats{
		Initiation: s.counters.initiation,
		Response:   s.counters.response,
		Cookie:     s.counters.cookie,
		Transport:  s.counters.transport,
		Arbitrated: s.counters.arbitrated,
		Dropped:    make(map[string]uint64, len(s.dropped)),
		Sessions:   len(s.sessions),
		Pending:    len(s.pending),
		Members:    len(s.members),
	}
	for k, v := range s.dropped {
		out.Dropped[k] = v
	}
	return out
}

// resolveMAC1Locked finds the member whose public key produced the packet's
// mac1. It returns toLocal when the switch itself is the responder.
func (s *Switch) resolveMAC1Locked(src addrKey, datagram []byte) (to *route, toLocal bool) {
	want := datagram[mac1Offset : mac1Offset+mac1Size]

	if h, ok := s.hints[src]; ok {
		if h.local {
			if s.hasLocal && s.localKey.equal(datagram, want) {
				return nil, true
			}
		} else if h.r != nil && h.r.mac1.equal(datagram, want) {
			return h.r, false
		}
		delete(s.hints, src)
	}

	for _, m := range s.members {
		if m.mac1.equal(datagram, want) {
			s.rememberHint(src, hint{r: m})
			return m, false
		}
	}
	if s.hasLocal && s.localKey.equal(datagram, want) {
		s.rememberHint(src, hint{local: true})
		return nil, true
	}
	return nil, false
}

// rememberHint bounds the hint table so spoofed sources cannot grow it without
// limit. Clearing is cheap: every entry is a cache miss away from being rebuilt.
func (s *Switch) rememberHint(src addrKey, h hint) {
	if len(s.hints) >= s.limit*4 {
		clear(s.hints)
	}
	s.hints[src] = h
}

// addrOfLocked prefers the member's observed endpoint over the address the
// datagram was originally seen from, so roaming follows the observation channel.
func (s *Switch) addrOfLocked(r *route, fallback *net.UDPAddr) *net.UDPAddr {
	if r != nil && r.ep != nil {
		return r.ep
	}
	return fallback
}

func (sess *session) ownerID() string {
	if sess.owner != nil {
		return sess.owner.id
	}
	return ""
}

func (p *pending) fromID() string {
	if p.from != nil {
		return p.from.id
	}
	return ""
}

func (s *Switch) drop(reason string) Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropLocked(reason)
}

func (s *Switch) dropLocked(reason string) Result {
	s.dropped[reason]++
	return Result{Outcome: OutcomeDropped, Reason: reason}
}

// deriveMAC1Key computes the keyed-BLAKE2s key WireGuard uses for mac1 of this
// responder: HASH("mac1----" || responder_public_key).
func deriveMAC1Key(pub [32]byte) [32]byte {
	h, _ := blake2s.New256(nil)
	_, _ = h.Write([]byte(mac1Label))
	_, _ = h.Write(pub[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// mac1Verifier holds the keyed BLAKE2s-128 instance used to verify mac1 for one
// responder. The instance is reused across packets with Reset, which keeps the
// key and therefore still binds it to that responder.
type mac1Verifier struct {
	h   hash.Hash
	out [mac1Size]byte
}

func newMAC1Verifier(pub [32]byte) *mac1Verifier {
	key := deriveMAC1Key(pub)
	h, err := blake2s.New128(key[:])
	if err != nil {
		return nil
	}
	return &mac1Verifier{h: h}
}

// equal reports whether the mac1 field of datagram matches this verifier. Only
// the first 116 bytes are authenticated, exactly as WireGuard does it.
func (v *mac1Verifier) equal(datagram, want []byte) bool {
	if v == nil {
		return false
	}
	v.h.Reset()
	_, _ = v.h.Write(datagram[:mac1Offset])
	sum := v.h.Sum(v.out[:0])
	return subtleCompare(sum, want)
}

func subtleCompare(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

func cloneAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	out := &net.UDPAddr{IP: append(net.IP(nil), a.IP...), Port: a.Port, Zone: a.Zone}
	return out
}

// String implements fmt.Stringer for logs.
func (r *Result) String() string {
	if r.Outcome == OutcomeForwarded {
		return fmt.Sprintf("forwarded to %s (%s)", r.DstID, r.Dst)
	}
	if r.Outcome == OutcomeDeliveredLocal {
		return "delivered to local observation peer"
	}
	return "dropped: " + r.Reason
}
