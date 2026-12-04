package relay

// These tests drive a whole switchNetwork with unmodified wireguard-go clients.
// They are the M1 gate: they prove that the observation channel learns member
// endpoints, that the switch forwards between members that never talk directly,
// and that the relay holds no network key.

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	wgtun "golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestSwitchNetworkForwardsBetweenPeers(t *testing.T) {
	cfg := DefaultConfig()
	cfg.KeyDir = t.TempDir()
	cfg.PcapDir = t.TempDir()

	n, err := newSwitchNetwork(cfg, "net-test", "10.9.0.0/24", "10.9.0.1", "wg-test", 0)
	if err != nil {
		t.Fatalf("new switch network: %v", err)
	}
	defer n.Stop()

	relayAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(n.listenPort))

	tunA := newTestTun("tun-a")
	tunB := newTestTun("tun-b")
	devA := newTestDevice(t, tunA)
	devB := newTestDevice(t, tunB)
	defer devA.Close()
	defer devB.Close()

	privA, pubA := newTestKeypair(t)
	privB, pubB := newTestKeypair(t)

	// Each client first handshakes with the relay's observation peer. That is
	// the only channel allowed to teach the relay where a member lives.
	configureTestPeer(t, devA, privA, n.publicKey, "10.9.0.1/32", relayAddr, 1)
	configureTestPeer(t, devB, privB, n.publicKey, "10.9.0.1/32", relayAddr, 1)

	if err := n.AddPeer(PeerConfig{PublicKey: pubA.String(), AssignedIP: "10.9.0.2"}); err != nil {
		t.Fatalf("add peer a: %v", err)
	}
	if err := n.AddPeer(PeerConfig{PublicKey: pubB.String(), AssignedIP: "10.9.0.3"}); err != nil {
		t.Fatalf("add peer b: %v", err)
	}

	waitEndpoints(t, n, pubA.String(), pubB.String())

	// Now the members can reach each other through the relay port. Neither of
	// them knows the other's real address.
	configureTestPeer(t, devA, privA, pubB, "10.9.0.3/32", relayAddr, 0)
	configureTestPeer(t, devB, privB, pubA, "10.9.0.2/32", relayAddr, 0)

	payload := []byte("through-the-switch")
	tunA.inject(testIPv4Packet(net.IPv4(10, 9, 0, 2), net.IPv4(10, 9, 0, 3), payload))

	got, ok := tunB.recv(10 * time.Second)
	if !ok {
		t.Fatalf("B received nothing; switch stats: %+v", n.Stats())
	}
	if string(got[20:]) != string(payload) {
		t.Fatalf("B received %q, want %q", got[20:], payload)
	}

	// The relay must have forwarded real datagrams, not just handshakes.
	if stats := n.Stats(); stats.Forwarded == 0 {
		t.Fatalf("forwarded counter stayed at zero: %+v", stats)
	}

	// The capture must show both directions: datagrams arriving on the relay
	// port and the forwarded copy leaving towards the member.
	records := readPcap(t, filepath.Join(cfg.PcapDir, "net-test.pcap"))
	var ingress, egress int
	for _, rec := range records {
		switch {
		case rec.dstPort == uint16(n.listenPort):
			ingress++
		case rec.srcPort == uint16(n.listenPort):
			egress++
		}
	}
	if ingress == 0 || egress == 0 {
		t.Fatalf("pcap records: %d ingress / %d egress, want both", ingress, egress)
	}
}

func TestSwitchNetworkObservationOnlyDropsForwarding(t *testing.T) {
	cfg := DefaultConfig()
	cfg.KeyDir = t.TempDir()

	n, err := newSwitchNetwork(cfg, "net-obs", "10.8.0.0/24", "10.8.0.1", "wg-obs", 0)
	if err != nil {
		t.Fatalf("new switch network: %v", err)
	}
	defer n.Stop()
	n.SetObservationOnly(true)

	rep, _ := hex.DecodeString(strings.Repeat("11", 32))
	peer, _ := hex.DecodeString(strings.Repeat("22", 32))
	var pubA, pubB [32]byte
	copy(pubA[:], rep)
	copy(pubB[:], peer)

	if err := n.AddPeer(PeerConfig{PublicKey: keyString(pubA), AssignedIP: "10.8.0.2"}); err != nil {
		t.Fatalf("add peer a: %v", err)
	}
	if err := n.AddPeer(PeerConfig{PublicKey: keyString(pubB), AssignedIP: "10.8.0.3"}); err != nil {
		t.Fatalf("add peer b: %v", err)
	}
	if n.forward.Load() {
		t.Fatal("forwarding must be off in observation-only mode")
	}
}

func TestParseObservedEndpoints(t *testing.T) {
	text := strings.Join([]string{
		"private_key=00",
		"listen_port=0",
		"public_key=" + strings.Repeat("ab", 32),
		"endpoint=203.0.113.7:51820",
		"last_handshake_time_sec=1700000000",
		"last_handshake_time_nsec=500000000",
		"rx_bytes=4096",
		"",
		"public_key=" + strings.Repeat("cd", 32),
		"rx_bytes=0",
		"",
	}, "\n")

	got := parseObservedEndpoints(text)
	if len(got) != 2 {
		t.Fatalf("got %d observations, want 2", len(got))
	}
	if got[0].Endpoint == nil || got[0].Endpoint.String() != "203.0.113.7:51820" {
		t.Fatalf("first endpoint = %v, want 203.0.113.7:51820", got[0].Endpoint)
	}
	if got[0].LastHandshakeTime.Unix() != 1700000000 {
		t.Fatalf("first handshake = %v, want 1700000000", got[0].LastHandshakeTime)
	}
	if got[0].RxBytes != 4096 {
		t.Fatalf("first rx_bytes = %d, want 4096", got[0].RxBytes)
	}
	if got[1].Endpoint != nil || !got[1].LastHandshakeTime.IsZero() {
		t.Fatalf("second observation should have no endpoint and no handshake: %+v", got[1])
	}
}

// waitEndpoints blocks until the observation device reports both peers, which
// also proves the relay accepted their handshakes.
func waitEndpoints(t *testing.T, n *switchNetwork, want ...string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		eps, err := n.ObservedEndpoints("gen")
		if err != nil {
			t.Fatalf("observed endpoints: %v", err)
		}
		seen := make(map[string]bool, len(eps))
		for _, ep := range eps {
			if ep.Endpoint != nil {
				seen[ep.PublicKey] = true
			}
		}
		if len(seen) >= len(want) {
			complete := true
			for _, key := range want {
				if !seen[key] {
					complete = false
					break
				}
			}
			if complete {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("observation device never reported all peers %v", want)
}

func newTestDevice(t *testing.T, tt *testTun) *device.Device {
	t.Helper()
	logger := &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf: func(f string, a ...any) {
			t.Logf("wg: "+f, a...)
		},
	}
	return device.NewDevice(tt, conn.NewDefaultBind(), logger)
}

func newTestKeypair(t *testing.T) (priv, pub wgtypes.Key) {
	t.Helper()
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatalf("X25519: %v", err)
	}
	copy(pub[:], p)
	return priv, pub
}

func keyString(k [32]byte) string {
	return wgtypes.Key(k).String()
}

// configureTestPeer installs one peer on a client device. keepalive > 0 makes
// the client handshake immediately, which is how the relay learns its endpoint.
func configureTestPeer(t *testing.T, dev *device.Device, priv, peerPub wgtypes.Key, allowedIP, endpoint string, keepalive int) {
	t.Helper()
	cfg := fmt.Sprintf(
		"private_key=%s\nlisten_port=0\npublic_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s\nendpoint=%s\n",
		hex.EncodeToString(priv[:]), hex.EncodeToString(peerPub[:]), allowedIP, endpoint,
	)
	if keepalive > 0 {
		cfg += fmt.Sprintf("persistent_keepalive_interval=%d\n", keepalive)
	}
	if err := dev.IpcSetOperation(strings.NewReader(cfg + "\n")); err != nil {
		t.Fatalf("IpcSetOperation: %v", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("device up: %v", err)
	}
}

func testIPv4Packet(src, dst net.IP, payload []byte) []byte {
	total := 20 + len(payload)
	b := make([]byte, total)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(total))
	b[8] = 64
	b[9] = 17
	copy(b[12:16], src.To4())
	copy(b[16:20], dst.To4())
	copy(b[20:], payload)
	return b
}

// testTun is a tun.Device backed by channels, so the test can inject plaintext
// packets and observe what the client decrypts.
type testTun struct {
	name   string
	in     chan []byte
	out    chan []byte
	events chan wgtun.Event
	closed chan struct{}
	once   sync.Once
}

func newTestTun(name string) *testTun {
	return &testTun{
		name:   name,
		in:     make(chan []byte, 64),
		out:    make(chan []byte, 64),
		events: make(chan wgtun.Event, 4),
		closed: make(chan struct{}),
	}
}

func (m *testTun) inject(pkt []byte) {
	select {
	case m.in <- pkt:
	case <-time.After(5 * time.Second):
		panic("testTun.inject: tun is not being read")
	}
}

func (m *testTun) recv(timeout time.Duration) ([]byte, bool) {
	select {
	case p := <-m.out:
		return p, true
	case <-time.After(timeout):
		return nil, false
	}
}

func (m *testTun) File() *os.File { return nil }

func (m *testTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-m.in:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-m.closed:
		return 0, os.ErrClosed
	}
}

func (m *testTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		p := append([]byte(nil), b[offset:]...)
		select {
		case m.out <- p:
		case <-m.closed:
			return 0, os.ErrClosed
		}
	}
	return len(bufs), nil
}

func (m *testTun) MTU() (int, error) { return 1420, nil }

func (m *testTun) Name() (string, error) { return m.name, nil }

func (m *testTun) Events() <-chan wgtun.Event { return m.events }

func (m *testTun) Close() error {
	m.once.Do(func() {
		close(m.closed)
		close(m.events)
	})
	return nil
}

func (m *testTun) BatchSize() int { return 1 }
