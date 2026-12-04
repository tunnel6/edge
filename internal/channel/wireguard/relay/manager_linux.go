//go:build linux

package relay

import (
	"context"
	"fmt"
	"net"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	logger "icool.io/yat/edge/pkg/log"
)

// linuxRelayManager serves every network through the user-space session
// switch: one UDP socket and one observation device per network. It creates no
// kernel WireGuard interface, route table, sysctl or netfilter state.
type linuxRelayManager struct {
	cfg         *Config
	mu          sync.RWMutex
	lifecycleMu sync.Mutex
	// interfaceMu serializes create/delete/stop across network work and
	// lifetime publication. Owner never takes this mu.
	interfaceMu  sync.Mutex
	observations observationLifetimes
	interfaces   map[string]*networkInterface // networkID -> interface state
	stopCh       chan struct{}
	running      bool
	wg           sync.WaitGroup

	// rateLimitStore persists per-peer rate limits across restarts.
	// Nil means rate limits are not persisted.
	rateLimitStore PeerRateLimitStore

	// rateLimitCache caches persisted rate limits keyed by "networkID/peerIP".
	// Populated once by RestorePeerRateLimits; updated on Set/Remove.
	rateLimitCache map[string]PeerRateLimitInfo

	// OnEndpointChange is called when a peer's observed endpoint changes.
	OnEndpointChange func(networkID, publicKey, endpoint string)
	onObservation    func(Observation)

	// OnHeartbeatTimeout is called when a peer's WireGuard handshake age
	// exceeds the heartbeat timeout (no successful handshake within the window).
	OnHeartbeatTimeout func(networkID, publicKey string)
}

type networkInterface struct {
	Generation      string
	Name            string
	NetworkID       string
	PublicKey       wgtypes.Key
	ListenPort      int
	AssignedIP      string
	CIDR            string
	ObservationOnly bool

	mu sync.Mutex
	// peerObserved maps publicKey → peer's current observed WG address.
	// Updated by the observe loop; read by DetectSameNATPeers.
	peerObserved map[string]*net.UDPAddr
	// sw is the per-network session switch. It also owns the observation
	// device that produces peerObserved.
	sw *switchNetwork
}

func NewLinuxRelayManager(cfg *Config) (RelayManager, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	publicHost, err := NormalizePublicHost(cfg.PublicEndpoint)
	if err != nil {
		return nil, err
	}
	copyConfig := *cfg
	copyConfig.PublicEndpoint = publicHost
	cfg = &copyConfig

	if cfg.KeyDir != "" {
		if err := os.MkdirAll(cfg.KeyDir, 0700); err != nil {
			return nil, fmt.Errorf("create key dir: %w", err)
		}
	}

	// Scan local physical subnets so CIDR suggestions can avoid them. The
	// switch is per-network and needs no host topology, but the deployment
	// hints still do.
	localSubnets, scanErr := ScanLocalSubnets()
	if scanErr != nil {
		logger.Warnf("failed to scan local subnets for CIDR suggestions: %v", scanErr)
	} else if len(localSubnets) > 0 {
		for _, s := range localSubnets {
			logger.Infof("local subnet detected: %s", s.String())
		}
	}
	cfg.ForbiddenSubnets = localSubnets

	return &linuxRelayManager{
		cfg:            cfg,
		interfaces:     make(map[string]*networkInterface),
		stopCh:         make(chan struct{}),
		rateLimitCache: make(map[string]PeerRateLimitInfo),
	}, nil
}

func (m *linuxRelayManager) SetOnEndpointChange(fn func(networkID, publicKey, endpoint string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.OnEndpointChange = fn
}

func (m *linuxRelayManager) SetOnObservation(fn func(Observation)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onObservation = fn
}

func (m *linuxRelayManager) WithCurrentObservation(sample Observation, consume func() error) error {
	return m.observations.withCurrent(sample, consume)
}

var _ ObservationSource = (*linuxRelayManager)(nil)
var _ ObservationMutationSource = (*linuxRelayManager)(nil)

func (m *linuxRelayManager) BindObservationMutations(gate func(func() error) error) (func(), error) {
	return m.observations.bind(gate)
}

func (m *linuxRelayManager) SetOnHeartbeatTimeout(fn func(networkID, publicKey string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.OnHeartbeatTimeout = fn
}

func (m *linuxRelayManager) SetObservationOnly(networkID string, observationOnly bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ni := m.interfaces[networkID]
	if ni == nil {
		return fmt.Errorf("no interface for network %s", networkID)
	}
	ni.ObservationOnly = observationOnly
	ni.sw.SetObservationOnly(observationOnly)
	if observationOnly {
		ni.mu.Lock()
		ni.peerObserved = make(map[string]*net.UDPAddr)
		ni.mu.Unlock()
	}
	return nil
}

func (m *linuxRelayManager) CreateNetworkInterface(req CreateInterfaceRequest) (*RelayNodeInfo, error) {
	m.interfaceMu.Lock()
	defer m.interfaceMu.Unlock()
	info, err := m.createNetworkInterface(req)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	generation := m.interfaces[req.NetworkID].Generation
	m.mu.RUnlock()
	// Publish only after setup releases the network-operation lock. No Owner
	// callback can wait for network I/O through the observation lifetime map.
	if err := m.observations.publish(req.NetworkID, generation); err != nil {
		return nil, err
	}
	return info, nil
}

func (m *linuxRelayManager) createNetworkInterface(req CreateInterfaceRequest) (*RelayNodeInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.interfaces[req.NetworkID]; exists {
		return nil, fmt.Errorf("interface already exists for network %s", req.NetworkID)
	}

	relayIP, err := firstUsableIP(req.CIDR)
	if err != nil {
		return nil, fmt.Errorf("calculate relay IP: %w", err)
	}
	ifName := m.cfg.InterfaceName(req.NetworkID)
	basePort := m.allocateInterfaceListenPortLocked()
	if basePort == 0 {
		return nil, fmt.Errorf("no available relay listen port")
	}

	n, err := newSwitchNetwork(m.cfg, req.NetworkID, req.CIDR, relayIP, ifName, basePort)
	if err != nil {
		return nil, err
	}
	n.SetObservationOnly(req.ObservationOnly)

	ni := &networkInterface{
		Generation:      uuid.NewString(),
		Name:            ifName,
		NetworkID:       req.NetworkID,
		PublicKey:       n.publicKey,
		ListenPort:      n.listenPort,
		AssignedIP:      relayIP,
		CIDR:            req.CIDR,
		ObservationOnly: req.ObservationOnly,
		peerObserved:    make(map[string]*net.UDPAddr),
		sw:              n,
	}
	m.interfaces[req.NetworkID] = ni

	endpoint := m.cfg.PublicEndpoint
	if endpoint != "" {
		endpoint = endpointWithPort(endpoint, n.listenPort)
	}

	logger.Infof("relay switch network ready: network=%s port=%d relay_ip=%s observation_only=%t",
		req.NetworkID, n.listenPort, relayIP, req.ObservationOnly)

	return &RelayNodeInfo{
		MemberID:      relayMemberID(req.NetworkID),
		PublicKey:     n.publicKey.String(),
		Endpoint:      endpoint,
		AssignedIP:    relayIP,
		ListenPort:    n.listenPort,
		PeerEndpoints: nil,
	}, nil
}

// allocateInterfaceListenPortLocked returns the first unused interface port.
// The old len(interfaces)-based allocation reused a live network's port after
// another network was deleted or switched relay modes.
//
// The caller must hold m.mu.
func (m *linuxRelayManager) allocateInterfaceListenPortLocked() int {
	base := m.cfg.ListenPortBase
	if base <= 0 {
		base = 58021
	}
	for port := base; port <= 65535; port++ {
		used := false
		for _, ni := range m.interfaces {
			if ni != nil && ni.ListenPort == port {
				used = true
				break
			}
		}
		if !used {
			return port
		}
	}
	return 0
}

func (m *linuxRelayManager) DeleteNetworkInterface(networkID string) error {
	m.interfaceMu.Lock()
	defer m.interfaceMu.Unlock()
	// Withdraw before any cleanup I/O. A blocked cleanup must never keep old
	// raw observations authoritative.
	if err := m.observations.retire(networkID); err != nil {
		return err
	}
	return m.deleteNetworkInterface(networkID)
}

func (m *linuxRelayManager) deleteNetworkInterface(networkID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	ni, ok := m.interfaces[networkID]
	if !ok {
		return nil
	}
	if err := ni.sw.Stop(); err != nil {
		logger.Warnf("failed to stop relay switch for network %s: %v", networkID, err)
	}
	// Clean up persisted rate limits for this network.
	m.deletePersistedRateLimits(networkID)
	delete(m.interfaces, networkID)
	return nil
}

// deletePersistedRateLimits drops the stored limits of a network on deletion.
func (m *linuxRelayManager) deletePersistedRateLimits(networkID string) {
	if m.rateLimitStore == nil {
		return
	}
	if err := m.rateLimitStore.DeleteNetworkPeerRateLimits(context.Background(), networkID); err != nil {
		logger.Warnf("failed to clean up rate limits for network %s: %v", networkID, err)
	}
}

func (m *linuxRelayManager) AddPeer(networkID string, peer PeerConfig) error {
	m.mu.RLock()
	ni, ok := m.interfaces[networkID]
	defaultRate := m.cfg.DefaultPeerRate
	defaultCeil := m.cfg.DefaultPeerCeil
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("no interface for network %s", networkID)
	}

	if err := ni.sw.AddPeer(peer); err != nil {
		return err
	}
	// Apply rate limit for the newly added peer.
	m.applyPeerRateLimits(networkID, ni, peer.AssignedIP, defaultRate, defaultCeil)
	return nil
}

// applyPeerRateLimits seeds a peer's egress limit from the config default and
// then overrides it with the persisted per-peer limit, if any. This ensures that
// peers with individually configured limits keep them across edge restarts,
// while peers without specific limits fall back to the edge-wide default.
func (m *linuxRelayManager) applyPeerRateLimits(networkID string, ni *networkInterface, peerIP string, defaultRate, defaultCeil uint64) {
	if defaultRate > 0 {
		ceil := defaultCeil
		if ceil == 0 {
			ceil = defaultRate
		}
		if err := ni.sw.SetPeerRateLimit(peerIP, defaultRate, ceil); err != nil {
			logger.Warnf("failed to apply default rate limit for %s/%s: %v", networkID, peerIP, err)
		}
	}
	cacheKey := networkID + "/" + peerIP
	m.mu.RLock()
	specific, hasSpecific := m.rateLimitCache[cacheKey]
	m.mu.RUnlock()
	if hasSpecific {
		if err := ni.sw.SetPeerRateLimit(peerIP, specific.Rate, specific.Ceil); err != nil {
			logger.Warnf("failed to apply persisted rate limit for %s/%s: %v", networkID, peerIP, err)
		}
	}
}

func (m *linuxRelayManager) RemovePeer(networkID string, publicKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ni, ok := m.interfaces[networkID]
	if !ok {
		return nil
	}
	ni.mu.Lock()
	delete(ni.peerObserved, publicKey)
	ni.mu.Unlock()
	return ni.sw.RemovePeer(publicKey)
}

func (m *linuxRelayManager) GetObservedEndpoints(networkID string) ([]ObservedEndpoint, error) {
	m.mu.RLock()
	ni, ok := m.interfaces[networkID]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("no interface for network %s", networkID)
	}

	endpoints, err := ni.sw.ObservedEndpoints(ni.Generation)
	if err != nil {
		return nil, err
	}
	// Same-NAT detection reads peerObserved, so it has to reflect the
	// observation device just like it reflected the kernel interface.
	ni.mu.Lock()
	for _, ep := range endpoints {
		if ep.Endpoint != nil {
			ni.peerObserved[ep.PublicKey] = cloneUDPAddr(ep.Endpoint)
		}
	}
	ni.mu.Unlock()
	return endpoints, nil
}

func peerEndpointString(addr *net.UDPAddr) string {
	if addr == nil {
		return "<none>"
	}
	return addr.String()
}

func (m *linuxRelayManager) GetRelayNodeInfo(networkID string) (*RelayNodeInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ni, ok := m.interfaces[networkID]
	if !ok {
		return nil, fmt.Errorf("no interface for network %s", networkID)
	}

	endpoint := m.cfg.PublicEndpoint
	if endpoint != "" {
		endpoint = endpointWithPort(endpoint, ni.ListenPort)
	}

	return &RelayNodeInfo{
		MemberID:      relayMemberID(networkID),
		PublicKey:     ni.PublicKey.String(),
		Endpoint:      endpoint,
		AssignedIP:    ni.AssignedIP,
		ListenPort:    ni.ListenPort,
		PeerEndpoints: nil,
	}, nil
}

func (m *linuxRelayManager) Start() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	if m.running {
		return nil
	}

	// Remove kernel state that pre-1.5 relay strategies left behind (WireGuard
	// interfaces, the yat_relay nftables table). The switch creates none of
	// them, so anything found here is stale.
	cleanupLegacyKernelState(m.cfg.InterfacePrefix)

	m.stopCh = make(chan struct{})
	m.running = true
	m.wg.Add(1)
	go m.observeLoop(m.stopCh)
	return nil
}

func (m *linuxRelayManager) Stop() error {
	var stopCh chan struct{}

	// Phase 1: signal goroutines to stop (release lifecycleMu before waiting).
	m.lifecycleMu.Lock()
	if !m.running {
		m.lifecycleMu.Unlock()
		return nil
	}
	stopCh = m.stopCh
	m.running = false
	m.stopCh = nil
	m.lifecycleMu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	m.wg.Wait()

	// Phase 2: stop every network switch (sockets, observation devices, pcap).
	m.interfaceMu.Lock()
	defer m.interfaceMu.Unlock()
	if err := m.observations.retireAll(); err != nil {
		return err
	}
	m.mu.Lock()
	for netID, ni := range m.interfaces {
		_ = ni.sw.Stop()
		delete(m.interfaces, netID)
	}
	m.mu.Unlock()

	// Phase 3: best-effort removal of the legacy nftables table in case the
	// process started before an upgrade finished its startup sweep.
	cleanupLegacyNFTTable()
	return nil
}

func (m *linuxRelayManager) observeLoop(stopCh chan struct{}) {
	defer m.wg.Done()

	interval := time.Duration(m.cfg.ObserveInterval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	heartbeatTimeout := time.Duration(m.cfg.HeartbeatTimeout) * time.Second
	if heartbeatTimeout <= 0 {
		heartbeatTimeout = 300 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			m.mu.RLock()
			networks := make([]string, 0, len(m.interfaces))
			for netID := range m.interfaces {
				networks = append(networks, netID)
			}
			endpointCallback := m.OnEndpointChange
			timeoutCallback := m.OnHeartbeatTimeout
			observationCallback := m.onObservation
			m.mu.RUnlock()

			// Log switch stats periodically.
			m.mu.RLock()
			for _, netID := range networks {
				ni := m.interfaces[netID]
				if ni != nil && ni.sw != nil {
					s := ni.sw.Stats()
					logger.Infof("switch stats: network=%s forwarded=%d dropped=%d errors=%d",
						netID, s.Forwarded, s.Dropped, s.Errors)
				}
			}
			m.mu.RUnlock()

			now := time.Now()
			for _, netID := range networks {
				endpoints, err := m.GetObservedEndpoints(netID)
				if err != nil {
					continue
				}

				for _, ep := range endpoints {
					// Raw samples include never-handshaked/reset peers; independent of legacy liveness.
					if observationCallback != nil {
						observationCallback(observationFromEndpoint(netID, ep))
					}
					// Liveness detection via handshake age (stateless).
					//
					// boringtun rekey cycle: REJECT_AFTER_TIME(180s) + next PK(25s)
					// + 1 RTT ≈ 210s peak. HeartbeatTimeout=300s tolerates this.
					//
					// Handshake age is the direct liveness signal:
					//   - Handshake fresh (≤ timeout) → peer alive
					//   - Handshake stale   (> timeout) → peer offline
					if ep.LastHandshakeTime.IsZero() {
						// Never handshaked — skip liveness check.
						continue
					}

					handshakeAge := now.Sub(ep.LastHandshakeTime)

					if handshakeAge <= heartbeatTimeout {
						logger.Debugf("WireGuard liveness: network=%s peer=%s handshake_age=%s rx_bytes=%d endpoint=%s",
							netID, shortKey(ep.PublicKey),
							handshakeAge.Round(time.Second),
							ep.RxBytes,
							peerEndpointString(ep.Endpoint))

						if endpointCallback != nil && ep.Endpoint != nil {
							endpointCallback(netID, ep.PublicKey, ep.Endpoint.String())
						}
					} else {
						logger.Infof("WireGuard liveness timeout: network=%s peer=%s handshake_age=%s (> %s) rx_bytes=%d",
							netID, shortKey(ep.PublicKey),
							handshakeAge.Round(time.Second),
							heartbeatTimeout.Round(time.Second),
							ep.RxBytes)
						if timeoutCallback != nil {
							timeoutCallback(netID, ep.PublicKey)
						}
					}
				}
				// Reconcile against member storage on every poll. Deduplicating
				// here loses unchanged endpoints after rejoin or a failed DB write.
				// Empty polls never clear the last persisted observation.
			}
		}
	}
}

func (m *linuxRelayManager) LocalSubnets() []net.IPNet {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cfg == nil {
		return nil
	}
	out := make([]net.IPNet, len(m.cfg.ForbiddenSubnets))
	copy(out, m.cfg.ForbiddenSubnets)
	return out
}

func (m *linuxRelayManager) SuggestCIDRs(existingCIDRs []string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cfg == nil {
		return nil
	}
	return GenerateSuggestedCIDRs(m.cfg.ForbiddenSubnets, existingCIDRs)
}

// DetectSameNATPeers groups peers by their observed public IP and returns
// all pairs that share the same IP.  Two peers behind the same public IP
// are very likely behind the same NAT and can potentially communicate
// directly over the LAN.
//
// When a peer's observed IP is a private/reserved address it means the
// peer is on the same LAN as the Edge itself.  All such peers are
// grouped under a synthetic key so they are detected as same-NAT pairs
// regardless of which specific private IP each one happens to use.
func (m *linuxRelayManager) DetectSameNATPeers(networkID string) []SameNATPair {
	m.mu.RLock()
	ni, ok := m.interfaces[networkID]
	m.mu.RUnlock()
	if !ok {
		return nil
	}

	// Group peer public keys by observed IP.
	// Private IPs are collapsed into a single group because those peers
	// are all on the Edge's local network and can reach each other
	// directly without traversing a NAT.
	const lanGroupKey = "lan"
	ni.mu.Lock()
	byIP := make(map[string][]string)
	for pubKey, addr := range ni.peerObserved {
		if addr == nil {
			continue
		}
		groupKey := addr.IP.String()
		if addr.IP.IsPrivate() || addr.IP.IsLoopback() {
			groupKey = lanGroupKey
		}
		byIP[groupKey] = append(byIP[groupKey], pubKey)
	}
	ni.mu.Unlock()

	// Collect pairs from groups with 2+ peers.
	var pairs []SameNATPair
	for ip, keys := range byIP {
		if len(keys) < 2 {
			continue
		}
		sort.Strings(keys)
		for i := 0; i < len(keys); i++ {
			for j := i + 1; j < len(keys); j++ {
				pairs = append(pairs, SameNATPair{
					PeerA:    keys[i],
					PeerB:    keys[j],
					PublicIP: ip,
				})
			}
		}
	}
	return pairs
}

func (m *linuxRelayManager) GetNetworkRuntimeInfo(networkID string) (*NetworkRuntimeInfo, error) {
	m.mu.RLock()
	ni, ok := m.interfaces[networkID]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("network interface not found: %s", networkID)
	}

	info := &NetworkRuntimeInfo{
		InterfaceName: ni.Name,
	}
	if ni.sw != nil {
		info.ForwarderStrategy = ni.sw.Name()
		info.ForwarderStats = ni.sw.Stats()
		info.PeerStats = ni.sw.PeerStats()
		info.RateLimits = ni.sw.PeerRateLimits()
	}
	return info, nil
}

func (m *linuxRelayManager) SetPeerRateLimit(networkID, peerIP string, rate, ceil uint64) error {
	m.mu.RLock()
	ni, ok := m.interfaces[networkID]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("network interface not found: %s", networkID)
	}
	if err := ni.sw.SetPeerRateLimit(peerIP, rate, ceil); err != nil {
		return err
	}
	// Update cache.
	cacheKey := networkID + "/" + peerIP
	m.mu.Lock()
	m.rateLimitCache[cacheKey] = PeerRateLimitInfo{Rate: rate, Ceil: ceil}
	m.mu.Unlock()
	// Persist to store (best-effort; log but don't fail the operation).
	if m.rateLimitStore != nil {
		if err := m.rateLimitStore.SavePeerRateLimit(context.Background(), networkID, peerIP, rate, ceil); err != nil {
			logger.Warnf("failed to persist rate limit for %s/%s: %v", networkID, peerIP, err)
		}
	}
	return nil
}

func (m *linuxRelayManager) RemovePeerRateLimit(networkID, peerIP string) error {
	m.mu.RLock()
	ni, ok := m.interfaces[networkID]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("network interface not found: %s", networkID)
	}
	if err := ni.sw.RemovePeerRateLimit(peerIP); err != nil {
		return err
	}
	// Update cache.
	cacheKey := networkID + "/" + peerIP
	m.mu.Lock()
	delete(m.rateLimitCache, cacheKey)
	m.mu.Unlock()
	// Remove from store.
	if m.rateLimitStore != nil {
		if err := m.rateLimitStore.DeletePeerRateLimit(context.Background(), networkID, peerIP); err != nil {
			logger.Warnf("failed to remove persisted rate limit for %s/%s: %v", networkID, peerIP, err)
		}
	}
	return nil
}

// GetPeerRateLimit returns the configured rate limit for a specific peer.
func (m *linuxRelayManager) GetPeerRateLimit(networkID, peerIP string) (PeerRateLimitInfo, bool) {
	m.mu.RLock()
	ni, ok := m.interfaces[networkID]
	m.mu.RUnlock()
	if !ok {
		return PeerRateLimitInfo{}, false
	}
	limits := ni.sw.PeerRateLimits()
	info, found := limits[peerIP]
	return info, found
}

// SetPeerRateLimitStore injects the persistence layer for rate limits.
func (m *linuxRelayManager) SetPeerRateLimitStore(store PeerRateLimitStore) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rateLimitStore = store
}

// RestorePeerRateLimits re-applies persisted rate limits to all active
// network interfaces. Call once after all networks have been created.
// Also populates the in-memory cache so that AddPeer can look up
// specific limits when peers reconnect.
func (m *linuxRelayManager) RestorePeerRateLimits() error {
	if m.rateLimitStore == nil {
		return nil
	}
	records, err := m.rateLimitStore.LoadPeerRateLimits(context.Background())
	if err != nil {
		return fmt.Errorf("load peer rate limits: %w", err)
	}
	// Populate cache.
	m.mu.Lock()
	for _, r := range records {
		cacheKey := r.NetworkID + "/" + r.PeerIP
		m.rateLimitCache[cacheKey] = PeerRateLimitInfo{Rate: r.Rate, Ceil: r.Ceil}
	}
	m.mu.Unlock()
	// Apply to active interfaces.
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range records {
		ni, ok := m.interfaces[r.NetworkID]
		if !ok {
			continue
		}
		if err := ni.sw.SetPeerRateLimit(r.PeerIP, r.Rate, r.Ceil); err != nil {
			logger.Warnf("failed to restore rate limit for %s/%s: %v", r.NetworkID, r.PeerIP, err)
		}
	}
	if len(records) > 0 {
		logger.Infof("restored %d peer rate limit(s) from storage", len(records))
	}
	return nil
}
