package relay

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"icool.io/yat/edge/internal/channel/wireguard/relay/sessionswitch"
	logger "icool.io/yat/edge/pkg/log"
)

// switchMemberLimit caps how many members one switch serves. The mac1 reverse
// lookup is O(members) on the first handshake of a new source address and
// O(1) afterwards, so this stays cheap well above the realistic network size.
const switchMemberLimit = 1024

// switchSweepInterval bounds how stale session and pending entries linger.
const switchSweepInterval = 15 * time.Second

// switchPeer is one member as the relay knows it. The switch keys its own state
// by public key, so that is the member ID here too.
type switchPeer struct {
	publicKey  string
	assignedIP string
}

// switchNetwork is one network served by the session switch: a UDP socket, the
// switch that routes datagrams, and the observation device that terminates the
// edge's own handshakes.
type switchNetwork struct {
	networkID string
	cidr      string
	relayIP   string
	network   string // logical name used in logs

	privateKey wgtypes.Key
	publicKey  wgtypes.Key

	udp        *net.UDPConn
	listenPort int

	// pcap captures ingress and egress datagrams when the operator enabled
	// it. Both fields are set once during construction, before any goroutine
	// starts, so they need no lock. localAP is the relay side address used in
	// the synthetic capture headers.
	pcap    *pcapWriter
	localAP netip.AddrPort

	sw   *sessionswitch.Switch
	bind *switchBind
	tun  *switchTun
	dev  *device.Device

	mu      sync.Mutex
	members map[string]switchPeer
	byIP    map[string]string
	// limits caches rate limits by assigned IP, including limits that arrived
	// before the peer joined. The switch itself keys limits by member ID.
	limits map[string]sessionswitch.RateLimit

	// forward is false in observation-only mode: datagrams are resolved and
	// counted but never written back out.
	forward atomic.Bool

	forwarded atomic.Uint64
	dropped   atomic.Uint64
	errors    atomic.Uint64

	closed   chan struct{}
	stopOnce sync.Once
	bg       sync.WaitGroup

	// refresh asks for an out-of-band observation read right after a datagram
	// reaches the observation device, so a peer that just handshaked becomes a
	// forwarding target in a few hundred milliseconds instead of one poll
	// interval.
	refresh chan struct{}

	// Drop bookkeeping for the periodic debug line; only sweepLoop touches it.
	lastReasons         map[string]uint64
	lastForwardDisabled uint64
}

// newSwitchNetwork binds the network's UDP port, starts the switch and brings
// up the observation device. basePort is the first candidate port.
func newSwitchNetwork(cfg *Config, networkID, cidr, relayIP, network string, basePort int) (*switchNetwork, error) {
	key, err := loadOrGenerateRelayKey(cfg.KeyDir, networkID)
	if err != nil {
		return nil, fmt.Errorf("keypair: %w", err)
	}

	n := &switchNetwork{
		networkID:   networkID,
		cidr:        cidr,
		relayIP:     relayIP,
		network:     network,
		privateKey:  key,
		publicKey:   key.PublicKey(),
		members:     make(map[string]switchPeer),
		byIP:        make(map[string]string),
		limits:      make(map[string]sessionswitch.RateLimit),
		closed:      make(chan struct{}),
		refresh:     make(chan struct{}, 1),
		lastReasons: make(map[string]uint64),
	}
	n.forward.Store(true)
	if err := n.listen(basePort); err != nil {
		return nil, err
	}
	n.initPcap(cfg)

	n.sw = sessionswitch.New(sessionswitch.Options{MemberLimit: switchMemberLimit})
	n.sw.SetLocalPublicKey([32]byte(n.publicKey))
	n.bind = newSwitchBind(n.sw, n.udp, n.captureEgress)
	n.tun = newSwitchTun("yat-obs-" + compactIdentifier(networkID, 8))
	// The observation device only handles handshakes and keepalives. Its own
	// diagnostics would land on stdout, so errors surface through the relay
	// manager instead.
	n.dev = device.NewDevice(n.tun, n.bind, device.NewLogger(device.LogLevelSilent, ""))

	n.bg.Add(3)
	go func() {
		defer n.bg.Done()
		n.serve()
	}()
	go func() {
		defer n.bg.Done()
		n.sweepLoop()
	}()
	go func() {
		defer n.bg.Done()
		n.refreshLoop()
	}()

	uapi := fmt.Sprintf("private_key=%s\n", hex.EncodeToString(n.privateKey[:]))
	if err := n.dev.IpcSetOperation(strings.NewReader(uapi)); err != nil {
		_ = n.Stop()
		return nil, fmt.Errorf("configure observation device: %w", err)
	}
	if err := n.dev.Up(); err != nil {
		_ = n.Stop()
		return nil, fmt.Errorf("start observation device: %w", err)
	}
	return n, nil
}

// listen takes the first free UDP port at or above basePort. A zero basePort
// lets the kernel pick, which is what tests use.
func (n *switchNetwork) listen(basePort int) error {
	if basePort < 0 {
		basePort = 58021
	}
	for port := basePort; port <= 65535; port++ {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: port})
		if err != nil {
			if errors.Is(err, syscall.EADDRINUSE) {
				continue
			}
			return fmt.Errorf("bind relay port %d: %w", port, err)
		}
		n.udp = conn
		// Port 0 means the kernel picked one, so read it back instead of
		// trusting the requested value.
		n.listenPort = conn.LocalAddr().(*net.UDPAddr).Port
		return nil
	}
	return fmt.Errorf("no available relay UDP port from %d", basePort)
}

// serve is the only reader of the network socket. Every datagram goes through
// the switch; forwarding and local delivery both leave through this same
// socket, so members see one stable relay port.
func (n *switchNetwork) serve() {
	buf := make([]byte, 65535)
	for {
		nr, src, err := n.udp.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-n.closed:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			n.errors.Add(1)
			continue
		}
		if nr <= 0 {
			continue
		}
		n.captureIngress(src, buf[:nr])
		res := n.sw.Handle(src, buf[:nr])
		switch res.Outcome {
		case sessionswitch.OutcomeDeliveredLocal:
			n.bind.deliver(src, buf[:nr])
			n.requestRefresh()
		case sessionswitch.OutcomeForwarded:
			if !n.forward.Load() {
				n.dropped.Add(1)
				continue
			}
			if res.Dst == nil {
				n.errors.Add(1)
				continue
			}
			if _, werr := n.udp.WriteToUDP(buf[:nr], res.Dst); werr != nil {
				n.errors.Add(1)
				continue
			}
			n.forwarded.Add(1)
			n.captureEgress(res.Dst.AddrPort(), buf[:nr])
		}
	}
}

// initPcap enables capture when the operator configured a directory. Any
// failure only disables the capture: a debugging aid must not keep a network
// from starting.
func (n *switchNetwork) initPcap(cfg *Config) {
	dir := strings.TrimSpace(cfg.PcapDir)
	if dir == "" {
		return
	}
	n.localAP = netip.AddrPortFrom(captureLocalIP(n.udp, cfg.PublicEndpoint), uint16(n.listenPort))
	w, err := newPcapWriter(dir, n.networkID)
	if err != nil {
		logger.Warnf("switch network %s: pcap capture disabled: %v", n.networkID, err)
		return
	}
	n.pcap = w
	logger.Infof("switch network %s: pcap capture enabled: %s (max %d MiB, then rotate to .1)",
		n.networkID, w.path(), pcapMaxFileBytes>>20)
}

// captureIngress records a datagram that arrived on the relay port, before the
// switch decides anything, so dropped traffic is visible too.
func (n *switchNetwork) captureIngress(src *net.UDPAddr, datagram []byte) {
	if n.pcap == nil {
		return
	}
	n.pcap.capture(src.AddrPort(), n.localAP, datagram)
}

// captureEgress records a datagram leaving the relay port, either forwarded
// towards a member or sent by the observation device.
func (n *switchNetwork) captureEgress(dst netip.AddrPort, datagram []byte) {
	if n.pcap == nil {
		return
	}
	n.pcap.capture(n.localAP, dst, datagram)
}

func (n *switchNetwork) sweepLoop() {
	ticker := time.NewTicker(switchSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-n.closed:
			return
		case <-ticker.C:
			n.sw.Sweep()
			n.logDrops()
		}
	}
}

// logDrops reports drop counters that grew since the previous sweep at debug
// level. This is the switch's replacement for nft counters: silence means
// nothing is being dropped.
func (n *switchNetwork) logDrops() {
	stats := n.sw.Stats()
	delta := make([]string, 0, len(stats.Dropped)+1)
	for reason, total := range stats.Dropped {
		if total > n.lastReasons[reason] {
			delta = append(delta, fmt.Sprintf("%s=%d", reason, total-n.lastReasons[reason]))
		}
		n.lastReasons[reason] = total
	}
	if total := n.dropped.Load(); total > n.lastForwardDisabled {
		delta = append(delta, fmt.Sprintf("forward_disabled=%d", total-n.lastForwardDisabled))
		n.lastForwardDisabled = total
	}
	if len(delta) == 0 {
		return
	}
	sort.Strings(delta)
	logger.Debugf("switch network %s: dropped %s", n.networkID, strings.Join(delta, " "))
}

func (n *switchNetwork) requestRefresh() {
	select {
	case n.refresh <- struct{}{}:
	default:
	}
}

// refreshLoop waits out the handshake processing time before reading the
// device. A datagram delivered here is answered locally, and the device records
// the peer's endpoint as soon as it validates mac1, so a short delay is enough
// while a longer one would only slow the first packet of a new session.
func (n *switchNetwork) refreshLoop() {
	for {
		select {
		case <-n.closed:
			return
		case <-n.refresh:
		}
		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-n.closed:
			timer.Stop()
			return
		case <-timer.C:
		}
		n.relearn()
	}
}

// relearn pushes the endpoints the observation device has validated back into
// the switch. This is the only path that may change a routing target.
func (n *switchNetwork) relearn() {
	eps, err := n.ObservedEndpoints("")
	if err != nil {
		return
	}
	for _, ep := range eps {
		if ep.Endpoint == nil || ep.PublicKey == "" {
			continue
		}
		n.sw.SetEndpoint(ep.PublicKey, ep.Endpoint)
	}
}

// AddPeer registers a member and configures the observation device for it.
// Re-adding an existing peer updates its address and endpoint instead.
func (n *switchNetwork) AddPeer(peer PeerConfig) error {
	if peer.AssignedIP == "" {
		return fmt.Errorf("peer %s has no assigned IP", shortKey(peer.PublicKey))
	}
	if _, _, err := net.ParseCIDR(peer.AssignedIP + "/32"); err != nil {
		return fmt.Errorf("parse peer allowed IP: %w", err)
	}
	key, err := wgtypes.ParseKey(peer.PublicKey)
	if err != nil {
		return fmt.Errorf("parse peer public key: %w", err)
	}

	var ep *net.UDPAddr
	if peer.Endpoint != "" {
		if addr, err := net.ResolveUDPAddr("udp", peer.Endpoint); err == nil {
			ep = addr
		}
	}

	n.mu.Lock()
	prev, existed := n.members[peer.PublicKey]
	if existed && prev.assignedIP != peer.AssignedIP {
		delete(n.byIP, prev.assignedIP)
	}
	n.members[peer.PublicKey] = switchPeer{publicKey: peer.PublicKey, assignedIP: peer.AssignedIP}
	n.byIP[peer.AssignedIP] = peer.PublicKey
	provisional, hasProvisional := n.limits[peer.AssignedIP]
	n.mu.Unlock()

	if !existed {
		err := n.sw.AddMember(sessionswitch.Member{
			ID:         peer.PublicKey,
			PublicKey:  [32]byte(key),
			Endpoint:   ep,
			AssignedIP: peer.AssignedIP,
		})
		if err != nil && !errors.Is(err, sessionswitch.ErrDuplicateID) {
			return fmt.Errorf("add member: %w", err)
		}
	} else {
		n.sw.SetAssignedIP(peer.PublicKey, peer.AssignedIP)
		if ep != nil {
			n.sw.SetEndpoint(peer.PublicKey, ep)
		}
	}

	if err := n.configurePeer(key, peer.AssignedIP, ep); err != nil {
		return err
	}
	if hasProvisional {
		if err := n.sw.SetRateLimit(peer.PublicKey, provisional); err != nil {
			return err
		}
	}
	return nil
}

// RemovePeer forgets a member everywhere.
func (n *switchNetwork) RemovePeer(publicKey string) error {
	n.mu.Lock()
	peer, ok := n.members[publicKey]
	delete(n.members, publicKey)
	if ok {
		delete(n.byIP, peer.assignedIP)
	}
	n.mu.Unlock()

	n.sw.RemoveMember(publicKey)
	if !ok {
		return nil
	}

	hexKey, err := base64KeyToHex(publicKey)
	if err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("public_key=" + hexKey + "\n")
	b.WriteString("remove=true\n")
	b.WriteString("\n")
	if err := n.dev.IpcSetOperation(strings.NewReader(b.String())); err != nil {
		return fmt.Errorf("remove observation peer: %w", err)
	}
	return nil
}

// configurePeer installs or refreshes one peer on the observation device.
func (n *switchNetwork) configurePeer(key wgtypes.Key, assignedIP string, ep *net.UDPAddr) error {
	var b strings.Builder
	// UAPI speaks lowercase hex; the rest of the relay speaks wgtypes.Key.
	b.WriteString("public_key=" + hex.EncodeToString(key[:]) + "\n")
	b.WriteString("replace_allowed_ips=true\n")
	b.WriteString("allowed_ip=" + assignedIP + "/32\n")
	if ep != nil {
		b.WriteString("endpoint=" + ep.String() + "\n")
	}
	b.WriteString("\n")
	if err := n.dev.IpcSetOperation(strings.NewReader(b.String())); err != nil {
		return fmt.Errorf("configure observation peer %s: %w", shortKey(key.String()), err)
	}
	return nil
}

// SetObservationOnly switches between forwarding and observing without
// changing the membership.
func (n *switchNetwork) SetObservationOnly(observationOnly bool) {
	n.forward.Store(!observationOnly)
}

// ObservedEndpoints reports what the observation device learned about each
// member. Only this channel may change a member's endpoint.
func (n *switchNetwork) ObservedEndpoints(generation string) ([]ObservedEndpoint, error) {
	startedAt := time.Now()
	text, err := n.dev.IpcGet()
	if err != nil {
		return nil, fmt.Errorf("read observation device: %w", err)
	}
	sampledAt := time.Now()

	out := parseObservedEndpoints(text)
	for i := range out {
		out[i].InterfaceGeneration = generation
		out[i].StartedAt = startedAt
		out[i].SampledAt = sampledAt
		if out[i].Endpoint != nil {
			n.sw.SetEndpoint(out[i].PublicKey, out[i].Endpoint)
		}
	}
	return out, nil
}

// parseObservedEndpoints turns the UAPI dump of the observation device into
// observations. Keys the device does not emit are left at their zero value.
func parseObservedEndpoints(text string) []ObservedEndpoint {
	var (
		out       []ObservedEndpoint
		cur       ObservedEndpoint
		sec, nsec int64
		seen      bool
	)
	flush := func() {
		if !seen {
			return
		}
		if sec != 0 || nsec != 0 {
			cur.LastHandshakeTime = time.Unix(sec, nsec)
		}
		out = append(out, cur)
		cur = ObservedEndpoint{}
		sec, nsec = 0, 0
		seen = false
	}
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			flush()
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "public_key":
			flush()
			cur.PublicKey = hexKeyToBase64(value)
			seen = cur.PublicKey != ""
		case "endpoint":
			if addr, err := net.ResolveUDPAddr("udp", value); err == nil {
				cur.Endpoint = addr
			}
		case "last_handshake_time_sec":
			if v, err := strconv.ParseInt(value, 10, 64); err == nil {
				sec = v
			}
		case "last_handshake_time_nsec":
			if v, err := strconv.ParseInt(value, 10, 64); err == nil {
				nsec = v
			}
		case "rx_bytes":
			if v, err := strconv.ParseInt(value, 10, 64); err == nil {
				cur.RxBytes = v
			}
		}
	}
	flush()
	return out
}

// hexKeyToBase64 converts a UAPI public key into the base64 form the rest of
// the relay uses, returning "" when the value is unusable.
func hexKeyToBase64(value string) string {
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != len(wgtypes.Key{}) {
		return ""
	}
	var k wgtypes.Key
	copy(k[:], raw)
	return k.String()
}

// base64KeyToHex is the inverse of hexKeyToBase64, for UAPI write operations.
func base64KeyToHex(value string) (string, error) {
	k, err := wgtypes.ParseKey(value)
	if err != nil {
		return "", fmt.Errorf("parse public key: %w", err)
	}
	return hex.EncodeToString(k[:]), nil
}

// Stop shuts the socket, the observation device and the background loops down.
func (n *switchNetwork) Stop() error {
	n.stopOnce.Do(func() {
		close(n.closed)
		if n.udp != nil {
			_ = n.udp.Close()
		}
		n.bg.Wait()
		if n.dev != nil {
			n.dev.Close()
		}
		if n.pcap != nil {
			written, skipped := n.pcap.stats()
			_ = n.pcap.Close()
			logger.Infof("switch network %s: pcap capture closed (%d records, %d skipped)", n.networkID, written, skipped)
		}
	})
	return nil
}

func (n *switchNetwork) Stats() ForwarderStats {
	stats := n.sw.Stats()
	byReason := make(map[string]uint64, len(stats.Dropped)+1)
	var dropped uint64
	for reason, count := range stats.Dropped {
		byReason[reason] = count
		dropped += count
	}
	if count := n.dropped.Load(); count > 0 {
		byReason["forward_disabled"] = count
		dropped += count
	}
	return ForwarderStats{
		Forwarded:       n.forwarded.Load(),
		Dropped:         dropped,
		Errors:          n.errors.Load(),
		DroppedByReason: byReason,
	}
}

func (n *switchNetwork) PeerStats() map[string]PeerTrafficStats {
	stats := n.sw.MemberStats()
	out := make(map[string]PeerTrafficStats, len(stats))
	for _, s := range stats {
		if s.AssignedIP == "" {
			continue
		}
		out[s.AssignedIP] = PeerTrafficStats{
			Bytes:   s.TxBytes + s.RxBytes,
			Packets: s.TxPackets + s.RxPackets,
			Dropped: s.Dropped,
		}
	}
	return out
}

// SetPeerRateLimit caps egress towards one peer. A limit for a peer that has
// not joined yet is remembered and applied by AddPeer.
func (n *switchNetwork) SetPeerRateLimit(peerIP string, rate, ceil uint64) error {
	if rate == 0 {
		return n.RemovePeerRateLimit(peerIP)
	}
	limit := sessionswitch.RateLimit{Rate: rate, Ceil: ceil}

	n.mu.Lock()
	n.limits[peerIP] = limit
	id, ok := n.byIP[peerIP]
	n.mu.Unlock()

	if !ok {
		return nil
	}
	return n.sw.SetRateLimit(id, limit)
}

func (n *switchNetwork) RemovePeerRateLimit(peerIP string) error {
	n.mu.Lock()
	delete(n.limits, peerIP)
	id, ok := n.byIP[peerIP]
	n.mu.Unlock()

	if ok {
		n.sw.RemoveRateLimit(id)
	}
	return nil
}

func (n *switchNetwork) PeerRateLimits() map[string]PeerRateLimitInfo {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.limits) == 0 {
		return nil
	}
	out := make(map[string]PeerRateLimitInfo, len(n.limits))
	for ip, limit := range n.limits {
		out[ip] = PeerRateLimitInfo{Rate: limit.Rate, Ceil: limit.Ceil}
	}
	return out
}

func (n *switchNetwork) Name() string { return "switch" }
