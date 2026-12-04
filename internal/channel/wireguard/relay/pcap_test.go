package relay

// Unit tests for the switch's pcap capture. They parse the file back with plain
// code instead of a pcap library, so the format assertions are explicit.

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type pcapRecord struct {
	srcIP, dstIP     netip.Addr
	srcPort, dstPort uint16
	payload          []byte
}

func TestPcapWriterRecordsDatagrams(t *testing.T) {
	dir := t.TempDir()
	w, err := newPcapWriter(dir, "net/1")
	if err != nil {
		t.Fatalf("new pcap writer: %v", err)
	}
	// The network ID is sanitized into a file name.
	if got, want := w.path(), filepath.Join(dir, "net_1.pcap"); got != want {
		t.Fatalf("path = %q, want %q", got, want)
	}

	client := netip.MustParseAddrPort("198.51.100.7:40123")
	relay := netip.MustParseAddrPort("203.0.113.5:58021")
	w.capture(client, relay, []byte("wg-ingress"))
	w.capture(relay, client, []byte("wg-egress"))
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	records := readPcap(t, w.path())
	if len(records) != 2 {
		t.Fatalf("got %d records, want 2", len(records))
	}
	for i, want := range []struct {
		src, dst netip.AddrPort
		payload  string
	}{
		{client, relay, "wg-ingress"},
		{relay, client, "wg-egress"},
	} {
		got := records[i]
		if got.srcIP != want.src.Addr() || got.srcPort != want.src.Port() {
			t.Fatalf("record %d src = %v:%d, want %v", i, got.srcIP, got.srcPort, want.src)
		}
		if got.dstIP != want.dst.Addr() || got.dstPort != want.dst.Port() {
			t.Fatalf("record %d dst = %v:%d, want %v", i, got.dstIP, got.dstPort, want.dst)
		}
		if string(got.payload) != want.payload {
			t.Fatalf("record %d payload = %q, want %q", i, got.payload, want.payload)
		}
	}

	if written, skipped := w.stats(); written != 2 || skipped != 0 {
		t.Fatalf("stats = %d written / %d skipped, want 2/0", written, skipped)
	}
}

func TestPcapWriterRotatesAtCap(t *testing.T) {
	dir := t.TempDir()
	w, err := newPcapWriter(dir, "net-rot")
	if err != nil {
		t.Fatalf("new pcap writer: %v", err)
	}
	// Header (24) + record header (16) + frame (42 + 20) = 102 per datagram.
	// A 150 byte cap leaves room for one record, so the second rotates.
	w.maxBytes = 150

	src := netip.MustParseAddrPort("198.51.100.7:40123")
	dst := netip.MustParseAddrPort("203.0.113.5:58021")
	payload := make([]byte, 20)
	w.capture(src, dst, payload)
	w.capture(src, dst, payload)
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	if got := len(readPcap(t, w.path())); got != 1 {
		t.Fatalf("current file has %d records, want 1", got)
	}
	previous := filepath.Join(dir, "net-rot.1.pcap")
	if _, err := os.Stat(previous); err != nil {
		t.Fatalf("rotated file missing: %v", err)
	}
	if got := len(readPcap(t, previous)); got != 1 {
		t.Fatalf("rotated file has %d records, want 1", got)
	}
	if written, _ := w.stats(); written != 2 {
		t.Fatalf("written = %d, want 2", written)
	}
}

func TestPcapWriterSkipsIPv6(t *testing.T) {
	w, err := newPcapWriter(t.TempDir(), "net-v6")
	if err != nil {
		t.Fatalf("new pcap writer: %v", err)
	}
	defer w.Close()

	src := netip.MustParseAddrPort("[2001:db8::1]:40000")
	dst := netip.MustParseAddrPort("[2001:db8::2]:58021")
	w.capture(src, dst, []byte("handshake"))

	written, skipped := w.stats()
	if written != 0 || skipped != 1 {
		t.Fatalf("stats = %d written / %d skipped, want 0/1", written, skipped)
	}
}

func TestPcapWriterNilSafe(t *testing.T) {
	var w *pcapWriter
	w.capture(netip.MustParseAddrPort("198.51.100.7:1"), netip.MustParseAddrPort("203.0.113.5:2"), []byte("x"))
	if err := w.Close(); err != nil {
		t.Fatalf("nil close: %v", err)
	}
	if written, skipped := w.stats(); written != 0 || skipped != 0 {
		t.Fatalf("nil stats = %d/%d, want 0/0", written, skipped)
	}
}

// readPcap parses a classic pcap file written by pcapWriter and fails the test
// on any structural problem, including a bad IPv4 header checksum.
func readPcap(t *testing.T, path string) []pcapRecord {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read pcap: %v", err)
	}
	if len(data) < 24 {
		t.Fatalf("pcap too short: %d bytes", len(data))
	}
	if magic := binary.LittleEndian.Uint32(data[0:4]); magic != 0xa1b2c3d4 {
		t.Fatalf("magic = %#x, want 0xa1b2c3d4", magic)
	}
	if major, minor := binary.LittleEndian.Uint16(data[4:6]), binary.LittleEndian.Uint16(data[6:8]); major != 2 || minor != 4 {
		t.Fatalf("version = %d.%d, want 2.4", major, minor)
	}
	if snaplen := binary.LittleEndian.Uint32(data[16:20]); snaplen != pcapSnaplen {
		t.Fatalf("snaplen = %d, want %d", snaplen, pcapSnaplen)
	}
	if link := binary.LittleEndian.Uint32(data[20:24]); link != pcapLinkEthernet {
		t.Fatalf("link type = %d, want %d", link, pcapLinkEthernet)
	}

	var out []pcapRecord
	offset := 24
	for offset < len(data) {
		if offset+16 > len(data) {
			t.Fatalf("truncated record header at offset %d", offset)
		}
		sec := binary.LittleEndian.Uint32(data[offset : offset+4])
		usec := binary.LittleEndian.Uint32(data[offset+4 : offset+8])
		incl := int(binary.LittleEndian.Uint32(data[offset+8 : offset+12]))
		orig := int(binary.LittleEndian.Uint32(data[offset+12 : offset+16]))
		offset += 16
		if incl != orig || offset+incl > len(data) {
			t.Fatalf("bad record length incl=%d orig=%d offset=%d", incl, orig, offset)
		}
		frame := data[offset : offset+incl]
		offset += incl

		if len(frame) < 42 {
			t.Fatalf("frame too short: %d bytes", len(frame))
		}
		if etherType := binary.BigEndian.Uint16(frame[12:14]); etherType != 0x0800 {
			t.Fatalf("ether type = %#x, want 0x0800", etherType)
		}
		ip := frame[14:34]
		if ip[0] != 0x45 || ip[9] != 17 {
			t.Fatalf("not an IPv4/UDP header: % x", ip[:10])
		}
		if total := int(binary.BigEndian.Uint16(ip[2:4])); total != len(frame)-14 {
			t.Fatalf("ip total length = %d, want %d", total, len(frame)-14)
		}
		if sum := ipv4Checksum(ip); sum != 0 {
			t.Fatalf("bad ipv4 header checksum: %#x", sum)
		}
		udp := frame[34:42]
		if length := int(binary.BigEndian.Uint16(udp[4:6])); length != len(frame)-34 {
			t.Fatalf("udp length = %d, want %d", length, len(frame)-34)
		}

		src, _ := netip.AddrFromSlice(ip[12:16])
		dst, _ := netip.AddrFromSlice(ip[16:20])
		out = append(out, pcapRecord{
			srcIP:   src,
			dstIP:   dst,
			srcPort: binary.BigEndian.Uint16(udp[0:2]),
			dstPort: binary.BigEndian.Uint16(udp[2:4]),
			payload: frame[42:],
		})
		if ts := time.Unix(int64(sec), int64(usec)*1000); ts.IsZero() {
			t.Fatalf("record %d has zero timestamp", len(out)-1)
		}
	}
	return out
}
