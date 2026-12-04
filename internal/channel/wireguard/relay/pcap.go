package relay

// With the kernel and eBPF strategies an operator can watch relay traffic with
// tcpdump on the WireGuard interface or the relay port. The switch strategy
// keeps every datagram in user space, so it provides the equivalent itself:
// when Config.PcapDir is set, each network writes a classic pcap file.
//
// Records are wrapped in synthetic Ethernet/IPv4/UDP headers, so Wireshark
// decodes them as ordinary WireGuard traffic: handshake types are labelled and,
// with the member keys, payloads can be decrypted. The relay side address in
// those headers is the bind address when it is a concrete IPv4, otherwise the
// public endpoint, otherwise 0.0.0.0 (e.g. when the endpoint is a hostname).
//
// Only IPv4 transport endpoints are captured. A member reached over IPv6 is
// counted as skipped instead of faking a broken IPv6 header: YAT relay
// endpoints are IPv4 today, and an invalid record would mislead the reader
// more than a gap.

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	logger "icool.io/yat/edge/pkg/log"
)

const (
	// pcapMaxFileBytes caps one capture file. Each network keeps two files
	// (current + previous), so capture can never occupy more than twice this
	// per network.
	pcapMaxFileBytes = 64 << 20
	pcapSnaplen      = 65535
	pcapLinkEthernet = 1
)

// pcapWriter appends datagrams to one network's capture file. Writes come from
// the forwarding loop and from the observation device's send path, so a mutex
// serializes them. Each call is one write syscall; that is acceptable for a
// debugging aid and keeps records visible immediately, like tcpdump.
type pcapWriter struct {
	mu   sync.Mutex
	dir  string
	base string

	file     *os.File
	size     int64
	maxBytes int64
	written  uint64
	skipped  atomic.Uint64
	failed   bool
}

func newPcapWriter(dir, networkID string) (*pcapWriter, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create pcap dir: %w", err)
	}
	w := &pcapWriter{
		dir:      dir,
		base:     sanitizePcapName(networkID),
		maxBytes: pcapMaxFileBytes,
	}
	if err := w.openLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

// capture records one datagram. It is nil-safe so call sites need no guard.
func (w *pcapWriter) capture(src, dst netip.AddrPort, datagram []byte) {
	if w == nil || len(datagram) == 0 {
		return
	}
	srcAddr, dstAddr := src.Addr().Unmap(), dst.Addr().Unmap()
	if !srcAddr.Is4() || !dstAddr.Is4() || len(datagram) > 65507 {
		w.skipped.Add(1)
		return
	}
	frame := pcapFrame(srcAddr, src.Port(), dstAddr, dst.Port(), datagram)
	now := time.Now()

	var record [16]byte
	binary.LittleEndian.PutUint32(record[0:4], uint32(now.Unix()))
	binary.LittleEndian.PutUint32(record[4:8], uint32(now.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(record[8:12], uint32(len(frame)))
	binary.LittleEndian.PutUint32(record[12:16], uint32(len(frame)))

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failed || w.file == nil {
		return
	}
	if w.size+int64(len(record)+len(frame)) > w.maxBytes {
		w.rotateLocked()
		if w.failed || w.file == nil {
			return
		}
	}
	if _, err := w.file.Write(record[:]); err != nil {
		w.failLocked("write", err)
		return
	}
	if _, err := w.file.Write(frame); err != nil {
		w.failLocked("write", err)
		return
	}
	w.size += int64(len(record) + len(frame))
	w.written++
}

func (w *pcapWriter) path() string { return filepath.Join(w.dir, w.base+".pcap") }

// stats reports how many datagrams were written and how many were skipped,
// which tests and the periodic debug line use.
func (w *pcapWriter) stats() (written, skipped uint64) {
	if w == nil {
		return 0, 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.written, w.skipped.Load()
}

// Close is nil-safe so switchNetwork.Stop can call it unconditionally.
func (w *pcapWriter) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

// openLocked creates a fresh capture file and writes the file header.
func (w *pcapWriter) openLocked() error {
	f, err := os.OpenFile(w.path(), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open pcap file: %w", err)
	}
	var header [24]byte
	binary.LittleEndian.PutUint32(header[0:4], 0xa1b2c3d4) // magic
	binary.LittleEndian.PutUint16(header[4:6], 2)          // major
	binary.LittleEndian.PutUint16(header[6:8], 4)          // minor
	binary.LittleEndian.PutUint32(header[16:20], pcapSnaplen)
	binary.LittleEndian.PutUint32(header[20:24], pcapLinkEthernet)
	if _, err := f.Write(header[:]); err != nil {
		_ = f.Close()
		return fmt.Errorf("write pcap header: %w", err)
	}
	w.file = f
	w.size = int64(len(header))
	return nil
}

// rotateLocked moves the current file to "<base>.1.pcap" (replacing the older
// one) and starts a new capture, so the newest traffic is always on disk.
func (w *pcapWriter) rotateLocked() {
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	previous := filepath.Join(w.dir, w.base+".1.pcap")
	_ = os.Remove(previous)
	if err := os.Rename(w.path(), previous); err != nil {
		w.failLocked("rotate", err)
		return
	}
	if err := w.openLocked(); err != nil {
		w.failLocked("rotate", err)
	}
}

// failLocked disables the capture after an I/O error. A broken debugging aid
// must never take the network down or flood the log.
func (w *pcapWriter) failLocked(op string, err error) {
	w.failed = true
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	logger.Warnf("pcap capture %s disabled after %s error: %v", w.path(), op, err)
}

// pcapFrame builds the Ethernet/IPv4/UDP envelope around one WireGuard
// datagram. The UDP checksum stays zero, which is legal for IPv4.
func pcapFrame(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, payload []byte) []byte {
	buf := make([]byte, 14+20+8+len(payload))

	// Ethernet: locally administered addresses, both directions look alike.
	copy(buf[0:6], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
	copy(buf[6:12], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02})
	binary.BigEndian.PutUint16(buf[12:14], 0x0800)

	ip := buf[14:34]
	ip[0] = 0x45 // IPv4, 5 header words
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+8+len(payload)))
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // don't fragment
	ip[8] = 64                                  // TTL
	ip[9] = 17                                  // UDP
	src4, dst4 := srcIP.As4(), dstIP.As4()
	copy(ip[12:16], src4[:])
	copy(ip[16:20], dst4[:])
	binary.BigEndian.PutUint16(ip[10:12], ipv4Checksum(ip))

	udp := buf[34:42]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))

	copy(buf[42:], payload)
	return buf
}

func ipv4Checksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(header); i += 2 {
		sum += uint32(header[i])<<8 | uint32(header[i+1])
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// sanitizePcapName keeps a network ID usable as a file name.
func sanitizePcapName(id string) string {
	var b strings.Builder
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "network"
	}
	return b.String()
}

// captureLocalIP picks the relay side address for synthetic headers: the bind
// address when it is a concrete IPv4, else the public endpoint when it is an
// IPv4 literal, else 0.0.0.0 so the record stays parseable.
func captureLocalIP(udp *net.UDPConn, publicEndpoint string) netip.Addr {
	if udp != nil {
		if la, ok := udp.LocalAddr().(*net.UDPAddr); ok {
			if addr := la.AddrPort().Addr().Unmap(); addr.Is4() && !addr.IsUnspecified() {
				return addr
			}
		}
	}
	if host, err := NormalizePublicHost(publicEndpoint); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			if addr = addr.Unmap(); addr.Is4() {
				return addr
			}
		}
	}
	return netip.IPv4Unspecified()
}
