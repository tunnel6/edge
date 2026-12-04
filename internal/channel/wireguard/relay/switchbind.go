package relay

import (
	"net"
	"net/netip"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"

	"icool.io/yat/edge/internal/channel/wireguard/relay/sessionswitch"
)

// observerMTU is advertised to the observation device. Nothing is ever written
// to the tun, so the value only feeds padding decisions on keepalives.
const observerMTU = 1420

// switchEndpoint is one member transport address in the shape the observation
// device expects. The switch keeps endpoints as *net.UDPAddr because that is
// what the relay manager and the observation callbacks speak, so both forms
// travel together.
type switchEndpoint struct {
	addr *net.UDPAddr
	ap   netip.AddrPort
}

var _ conn.Endpoint = (*switchEndpoint)(nil)

func newSwitchEndpoint(addr *net.UDPAddr) *switchEndpoint {
	ip, _ := netip.AddrFromSlice(addr.IP)
	ip = ip.Unmap()
	return &switchEndpoint{
		addr: cloneUDPAddr(addr),
		ap:   netip.AddrPortFrom(ip, uint16(addr.Port)),
	}
}

func parseSwitchEndpoint(s string) (*switchEndpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &switchEndpoint{
		addr: net.UDPAddrFromAddrPort(ap),
		ap:   ap,
	}, nil
}

func (e *switchEndpoint) ClearSrc() {}

// SrcToString stays empty: the observation device always sends through the
// network socket, so there is no sticky source to report.
func (e *switchEndpoint) SrcToString() string { return "" }

func (e *switchEndpoint) DstToString() string { return e.ap.String() }

// DstToBytes feeds the mac2 cookie construction. It must match the encoding the
// peer uses for this address, which is the same netip representation the
// standard bind uses.
func (e *switchEndpoint) DstToBytes() []byte {
	b, _ := e.ap.MarshalBinary()
	return b
}

func (e *switchEndpoint) DstIP() netip.Addr { return e.ap.Addr() }

func (e *switchEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

// switchInbound is one datagram the switch decided belongs to the observation
// device.
type switchInbound struct {
	ep       *switchEndpoint
	datagram []byte
}

// switchBind is the conn.Bind of the observation device. It never listens: the
// network socket already does, and the switch hands it the datagrams whose mac1
// names the edge's observation key. Everything the device sends goes back out
// through that same socket, so members see a single stable source port.
type switchBind struct {
	sw  *sessionswitch.Switch
	udp *net.UDPConn
	// egress, when set, observes every datagram the device sends; the network
	// uses it for pcap capture. It must not block.
	egress func(dst netip.AddrPort, datagram []byte)

	inbound chan switchInbound
	closed  chan struct{}
	once    sync.Once

	mu     sync.Mutex
	opened bool
}

var _ conn.Bind = (*switchBind)(nil)

func newSwitchBind(sw *sessionswitch.Switch, udp *net.UDPConn, egress func(dst netip.AddrPort, datagram []byte)) *switchBind {
	return &switchBind{
		sw:      sw,
		udp:     udp,
		egress:  egress,
		inbound: make(chan switchInbound, 64),
		closed:  make(chan struct{}),
	}
}

// Open never touches a socket; the network socket is bound once for both the
// switch and this device, and the port is reported by the relay manager.
func (b *switchBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.opened {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	b.opened = true
	return []conn.ReceiveFunc{b.receive}, 0, nil
}

func (b *switchBind) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	if len(packets) == 0 || len(sizes) == 0 || len(eps) == 0 {
		return 0, nil
	}
	select {
	case in, ok := <-b.inbound:
		if !ok {
			return 0, net.ErrClosed
		}
		if len(packets[0]) < len(in.datagram) {
			// The device always offers MaxContentSize buffers, so this can only
			// mean a protocol change; dropping is safer than a short read.
			return 0, nil
		}
		sizes[0] = copy(packets[0], in.datagram)
		eps[0] = in.ep
		return 1, nil
	case <-b.closed:
		return 0, net.ErrClosed
	}
}

func (b *switchBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.opened {
		return nil
	}
	b.opened = false
	b.once.Do(func() { close(b.closed) })
	return nil
}

// SetMark is a no-op: observation traffic leaves through the shared network
// socket, whose mark would also apply to member traffic.
func (b *switchBind) SetMark(mark uint32) error { return nil }

func (b *switchBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	target, ok := ep.(*switchEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	var firstErr error
	for _, buf := range bufs {
		// Learn the device's own indices before the datagram leaves, so the
		// reply that carries one is delivered back here.
		b.sw.NoteLocalOutbound(buf)
		_, err := b.udp.WriteToUDP(buf, target.addr)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if b.egress != nil {
			b.egress(target.ap, buf)
		}
	}
	return firstErr
}

func (b *switchBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return parseSwitchEndpoint(s)
}

func (b *switchBind) BatchSize() int { return 1 }

// deliver queues one datagram for the observation device. It never blocks: the
// observation channel only carries handshakes and keepalives, so a full queue
// means the device is stuck, and stalling the forwarding loop for it would take
// the whole network down.
func (b *switchBind) deliver(src *net.UDPAddr, datagram []byte) {
	buf := make([]byte, len(datagram))
	copy(buf, datagram)
	select {
	case b.inbound <- switchInbound{ep: newSwitchEndpoint(src), datagram: buf}:
	default:
	}
}

// switchTun is the tun.Device of the observation device. It has no file
// descriptor and never carries payload: the edge only answers handshakes and
// acknowledges keepalives, so reads block until close and writes are discarded.
type switchTun struct {
	name   string
	closed chan struct{}
	events chan tun.Event
	once   sync.Once
}

var _ tun.Device = (*switchTun)(nil)

func newSwitchTun(name string) *switchTun {
	return &switchTun{
		name:   name,
		closed: make(chan struct{}),
		events: make(chan tun.Event, 1),
	}
}

func (t *switchTun) File() *os.File { return nil }

func (t *switchTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	<-t.closed
	return 0, os.ErrClosed
}

func (t *switchTun) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	default:
		return len(bufs), nil
	}
}

func (t *switchTun) MTU() (int, error) { return observerMTU, nil }

func (t *switchTun) Name() (string, error) { return t.name, nil }

func (t *switchTun) Events() <-chan tun.Event { return t.events }

func (t *switchTun) Close() error {
	t.once.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}

func (t *switchTun) BatchSize() int { return 1 }
