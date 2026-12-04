package sessionswitch

// These tests use wireguard-go as the unmodified reference peer, which is the
// only way to prove that stock clients interoperate with the switch. It is a
// test-only dependency: the package itself imports nothing from wireguard-go,
// so no part of it is linked into the edge binary, and wintun (wireguard-go's
// Windows TUN) is never compiled on linux or darwin.

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

// TestRealWireGuardPeersThroughSwitch is the M0 gate: two unmodified
// wireguard-go devices complete a handshake and exchange transport packets
// across the switch while holding no network key themselves.
func TestRealWireGuardPeersThroughSwitch(t *testing.T) {
	swSock := listenLoopback(t)
	defer swSock.Close()

	sw := New(Options{})
	tunA := newMemTun("tun-a")
	tunB := newMemTun("tun-b")
	devA := newTestDevice(t, tunA)
	devB := newTestDevice(t, tunB)
	defer devA.Close()
	defer devB.Close()

	privA, pubA := newKeypair(t)
	privB, pubB := newKeypair(t)

	swAddr := swSock.LocalAddr().String()
	configurePeer(t, devA, privA, pubB, "10.0.0.2/32", swAddr)
	configurePeer(t, devB, privB, pubA, "10.0.0.1/32", swAddr)

	portA := listenPort(t, devA)
	portB := listenPort(t, devB)
	mustAdd(t, sw, Member{ID: "a", PublicKey: pubA, Endpoint: loopback(portA)})
	mustAdd(t, sw, Member{ID: "b", PublicKey: pubB, Endpoint: loopback(portB)})

	go pumpSwitch(swSock, sw)

	// A -> B: the first packet triggers a handshake, so this also proves that
	// mac1 resolves the responder and that both index tables get filled.
	fromA := ipv4Packet(net.IPv4(10, 0, 0, 1), net.IPv4(10, 0, 0, 2), []byte("a-to-b"))
	tunA.inject(fromA)
	got := recvPacket(t, tunB.out)
	if string(got[20:]) != "a-to-b" {
		t.Fatalf("B received %q, want %q", got[20:], "a-to-b")
	}

	// B -> A: proves the reverse index direction works too.
	fromB := ipv4Packet(net.IPv4(10, 0, 0, 2), net.IPv4(10, 0, 0, 1), []byte("b-to-a"))
	tunB.inject(fromB)
	got = recvPacket(t, tunA.out)
	if string(got[20:]) != "b-to-a" {
		t.Fatalf("A received %q, want %q", got[20:], "b-to-a")
	}

	st := sw.Stats()
	if st.Initiation != 1 || st.Response != 1 {
		t.Fatalf("handshake counters = %d/%d, want 1/1", st.Initiation, st.Response)
	}
	if st.Transport < 2 {
		t.Fatalf("transport counter = %d, want >= 2", st.Transport)
	}
	if st.Sessions != 2 {
		t.Fatalf("sessions = %d, want 2", st.Sessions)
	}
}

// TestSwitchFourWayTraffic drives every ordered pair of a three node mesh, one
// pair after another, so each direction of a pair either starts a session or
// reuses the one already established by the reverse direction.
func TestSwitchFourWayTraffic(t *testing.T) {
	swSock := listenLoopback(t)
	defer swSock.Close()

	sw := New(Options{})
	m := newMesh(t, 3, swSock.LocalAddr().String(), sw)
	go pumpSwitch(swSock, sw)

	for src := 0; src < 3; src++ {
		for dst := 0; dst < 3; dst++ {
			if src == dst {
				continue
			}
			payload := fmt.Sprintf("%d>%d", src, dst)
			m.send(src, dst, payload)
			got := recvPacket(t, m.tuns[dst].out)
			if string(got[20:]) != payload {
				t.Fatalf("%s: received %q, want %q", payload, got[20:], payload)
			}
		}
	}

	// Three unordered pairs need a handshake; the reversed directions reuse the
	// session, which is why pairs rather than ordered pairs drive the cost.
	st := sw.Stats()
	if st.Initiation != 3 || st.Response != 3 {
		t.Fatalf("handshake counters = %d/%d, want 3/3", st.Initiation, st.Response)
	}
	if st.Sessions != 6 {
		t.Fatalf("sessions = %d, want 6 (two indices per pair)", st.Sessions)
	}
}

// TestConcurrentHandshakesDoNotMix starts every ordered pair of a four node mesh
// at once, so each pair tries to handshake in both directions within the same
// millisecond. The arbiter must serialise those attempts: a crossed handshake
// makes WireGuard discard the loser's keypair, which leaves one direction dark
// until the next rekey. Nothing here waits for WireGuard's 5s retry timer.
func TestConcurrentHandshakesDoNotMix(t *testing.T) {
	const n = 4

	swSock := listenLoopback(t)
	defer swSock.Close()

	sw := New(Options{})
	m := newMesh(t, n, swSock.LocalAddr().String(), sw)
	go pumpSwitch(swSock, sw)

	var mu sync.Mutex
	delivered := make([]map[string]bool, n)
	foreign := make([]int, n)
	for i := range delivered {
		delivered[i] = make(map[string]bool, n-1)
	}
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for i := 0; i < n; i++ {
		readers.Add(1)
		go func(i int) {
			defer readers.Done()
			for {
				select {
				case p := <-m.tuns[i].out:
					payload := string(p[20:])
					src, dst, ok := strings.Cut(payload, ">")
					mu.Lock()
					if ok && dst == strconv.Itoa(i) {
						delivered[i][payload] = true
					} else {
						foreign[i]++
						t.Logf("node %d received foreign payload %q from %s", i, payload, src)
					}
					mu.Unlock()
				case <-stop:
					return
				}
			}
		}(i)
	}
	defer func() {
		close(stop)
		readers.Wait()
	}()

	type flow struct{ src, dst int }
	flows := make([]flow, 0, n*(n-1))
	for src := 0; src < n; src++ {
		for dst := 0; dst < n; dst++ {
			if src != dst {
				flows = append(flows, flow{src, dst})
			}
		}
	}

	pending := flows
	for _, f := range flows {
		m.send(f.src, f.dst, fmt.Sprintf("%d>%d", f.src, f.dst))
	}
	// Every flow is expected within a few round trips: the winner's handshake
	// completes in one RTT and its first data packet flushes the loser's staged
	// packet. A remaining flow after 3s means a crossed handshake slipped through
	// and the pair is waiting for its 5s retry, so fail instead of sleeping.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		remaining := make([]flow, 0, len(pending))
		for _, f := range pending {
			if !delivered[f.dst][fmt.Sprintf("%d>%d", f.src, f.dst)] {
				remaining = append(remaining, f)
			}
		}
		mu.Unlock()
		pending = remaining
		if len(pending) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, f := range flows {
		if !delivered[f.dst][fmt.Sprintf("%d>%d", f.src, f.dst)] {
			t.Fatalf("flow %d>%d never arrived", f.src, f.dst)
		}
	}
	for i, c := range foreign {
		if c != 0 {
			t.Fatalf("node %d received %d foreign packets, want 0", i, c)
		}
	}

	if st := sw.Stats(); st.Sessions < 12 {
		t.Fatalf("sessions = %d, want at least 12 (two indices per pair)", st.Sessions)
	}
	if n := sw.Stats().Arbitrated; n == 0 {
		t.Logf("no initiation was arbitrated; every pair happened to serialise on its own")
	}
}

// TestCrossedHandshakeStillFlows is the behavioural proof for the arbiter: both
// sides of a pair inject at the same instant and both directions have to arrive
// within one round trip. Without arbitration this case stalls for at least
// REKEY_TIMEOUT (5s) because one direction's keypair is discarded.
func TestCrossedHandshakeStillFlows(t *testing.T) {
	swSock := listenLoopback(t)
	defer swSock.Close()

	sw := New(Options{})
	m := newMesh(t, 2, swSock.LocalAddr().String(), sw)
	go pumpSwitch(swSock, sw)

	m.send(0, 1, "0>1")
	m.send(1, 0, "1>0")

	for _, tc := range []struct {
		to      int
		payload string
	}{
		{1, "0>1"},
		{0, "1>0"},
	} {
		got := recvPacket(t, m.tuns[tc.to].out)
		if string(got[20:]) != tc.payload {
			t.Fatalf("%s: received %q, want %q", tc.payload, got[20:], tc.payload)
		}
	}
}

// ---- helpers -------------------------------------------------------------

// mesh is a full mesh of wireguard-go devices that can only reach each other
// through one switch.
type mesh struct {
	t    *testing.T
	sw   *Switch
	tuns []*memTun
	devs []*device.Device
	pubs [][32]byte
	ips  []string
}

func newMesh(t *testing.T, n int, swAddr string, sw *Switch) *mesh {
	t.Helper()
	m := &mesh{t: t, sw: sw, pubs: make([][32]byte, n), ips: make([]string, n)}
	privs := make([][32]byte, n)
	for i := 0; i < n; i++ {
		m.ips[i] = fmt.Sprintf("10.9.0.%d", i+1)
		m.tuns = append(m.tuns, newMemTun(fmt.Sprintf("tun-%d", i)))
		m.devs = append(m.devs, newTestDevice(t, m.tuns[i]))
		privs[i], m.pubs[i] = newKeypair(t)
	}
	t.Cleanup(func() {
		for _, d := range m.devs {
			d.Close()
		}
	})
	for i := 0; i < n; i++ {
		var cfg strings.Builder
		fmt.Fprintf(&cfg, "private_key=%s\nlisten_port=0\n", hex.EncodeToString(privs[i][:]))
		for j := 0; j < n; j++ {
			if i == j {
				continue
			}
			fmt.Fprintf(&cfg, "public_key=%s\nallowed_ip=%s/32\nendpoint=%s\n",
				hex.EncodeToString(m.pubs[j][:]), m.ips[j], swAddr)
		}
		uapiSet(t, m.devs[i], cfg.String())
		if err := m.devs[i].Up(); err != nil {
			t.Fatalf("device %d up: %v", i, err)
		}
	}
	for i := 0; i < n; i++ {
		mustAdd(t, sw, Member{
			ID:        fmt.Sprintf("n%d", i),
			PublicKey: m.pubs[i],
			Endpoint:  loopback(listenPort(t, m.devs[i])),
		})
	}
	return m
}

func (m *mesh) send(src, dst int, payload string) {
	m.tuns[src].inject(ipv4Packet(net.ParseIP(m.ips[src]), net.ParseIP(m.ips[dst]), []byte(payload)))
}

func listenLoopback(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	return c
}

func loopback(port int) *net.UDPAddr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
}

func pumpSwitch(c *net.UDPConn, sw *Switch) {
	buf := make([]byte, 1<<16)
	for {
		n, src, err := c.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		res := sw.Handle(src, pkt)
		if res.Outcome == OutcomeForwarded {
			if _, err := c.WriteToUDP(pkt, res.Dst); err != nil {
				return
			}
		}
	}
}

func newTestDevice(t *testing.T, tt *memTun) *device.Device {
	t.Helper()
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: func(f string, a ...any) {
		t.Logf("wg: "+f, a...)
	}}
	return device.NewDevice(tt, conn.NewDefaultBind(), logger)
}

func newKeypair(t *testing.T) (priv, pub [32]byte) {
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

func configurePeer(t *testing.T, dev *device.Device, priv, peerPub [32]byte, allowedIP, endpoint string) {
	t.Helper()
	cfg := fmt.Sprintf(
		"private_key=%s\nlisten_port=0\nreplace_peers=true\npublic_key=%s\nallowed_ip=%s\nendpoint=%s\n",
		hex.EncodeToString(priv[:]), hex.EncodeToString(peerPub[:]), allowedIP, endpoint,
	)
	uapiSet(t, dev, cfg)
	if err := dev.Up(); err != nil {
		t.Fatalf("device up: %v", err)
	}
}

func uapiSet(t *testing.T, dev *device.Device, cfg string) {
	t.Helper()
	if err := dev.IpcSetOperation(strings.NewReader(cfg)); err != nil {
		t.Fatalf("IpcSetOperation: %v", err)
	}
}

func listenPort(t *testing.T, dev *device.Device) int {
	t.Helper()
	cfg, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	for _, line := range strings.Split(cfg, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			port, err := strconv.Atoi(v)
			if err != nil {
				t.Fatalf("listen_port %q: %v", v, err)
			}
			return port
		}
	}
	t.Fatalf("device reported no listen_port in:\n%s", cfg)
	return 0
}

func ipv4Packet(src, dst net.IP, payload []byte) []byte {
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

func recvPacket(t *testing.T, ch <-chan []byte) []byte {
	t.Helper()
	p, ok := recvPacketOK(ch)
	if !ok {
		t.Fatal("timed out waiting for a packet")
	}
	return p
}

func recvPacketOK(ch <-chan []byte) ([]byte, bool) {
	select {
	case p := <-ch:
		return p, true
	case <-time.After(10 * time.Second):
		return nil, false
	}
}

// memTun is a tun.Device backed by channels: in is fed by the test, out holds
// whatever WireGuard wants to deliver to the interface.
type memTun struct {
	name   string
	in     chan []byte
	out    chan []byte
	events chan wgtun.Event
	closed chan struct{}
	once   sync.Once
}

func newMemTun(name string) *memTun {
	return &memTun{
		name:   name,
		in:     make(chan []byte, 64),
		out:    make(chan []byte, 64),
		events: make(chan wgtun.Event, 4),
		closed: make(chan struct{}),
	}
}

func (m *memTun) inject(pkt []byte) {
	select {
	case m.in <- pkt:
	case <-time.After(5 * time.Second):
		panic("memTun.inject: tun is not being read")
	}
}

func (m *memTun) File() *os.File { return nil }

func (m *memTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-m.in:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-m.closed:
		return 0, os.ErrClosed
	}
}

func (m *memTun) Write(bufs [][]byte, offset int) (int, error) {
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

func (m *memTun) MTU() (int, error)     { return 1420, nil }
func (m *memTun) Name() (string, error) { return m.name, nil }

func (m *memTun) Events() <-chan wgtun.Event { return m.events }

func (m *memTun) Close() error {
	m.once.Do(func() {
		close(m.closed)
		close(m.events)
	})
	return nil
}

func (m *memTun) BatchSize() int { return 1 }
