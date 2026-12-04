package wireguard

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Peer ingress control-plane limits. The Edge is the configuration authority:
// it normalizes and validates entries before persisting them, but never
// installs any route for them (invariants I1/I4).
const (
	MaxIngressPrefixesPerMember  = 32
	MaxIngressPrefixesPerNetwork = 256
	MinIngressPrefixBits         = 8
	MaxIngressPrefixNoteLength   = 256
)

// NormalizeIngressPrefixes trims, canonicalizes and deduplicates entries.
// Host bits are masked off (the owner sees the normalized form echoed back);
// kind is derived from the prefix length instead of trusting the caller.
func NormalizeIngressPrefixes(entries []IngressPrefix) ([]IngressPrefix, error) {
	if len(entries) > MaxIngressPrefixesPerMember {
		return nil, fmt.Errorf("ingress prefixes per member exceed %d", MaxIngressPrefixesPerMember)
	}
	normalized := make([]IngressPrefix, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		item, err := normalizeIngressPrefix(entry)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[item.Prefix]; ok {
			continue
		}
		seen[item.Prefix] = struct{}{}
		normalized = append(normalized, item)
	}
	sort.Slice(normalized, func(i, j int) bool { return normalized[i].Prefix < normalized[j].Prefix })
	return normalized, nil
}

func normalizeIngressPrefix(entry IngressPrefix) (IngressPrefix, error) {
	raw := strings.TrimSpace(entry.Prefix)
	if raw == "" {
		return IngressPrefix{}, fmt.Errorf("ingress prefix cannot be empty")
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return IngressPrefix{}, fmt.Errorf("invalid ingress prefix %q: %w", raw, err)
	}
	if !prefix.Addr().Is4() {
		return IngressPrefix{}, fmt.Errorf("ingress prefix %q must be IPv4", raw)
	}
	if prefix.Bits() < MinIngressPrefixBits {
		return IngressPrefix{}, fmt.Errorf("ingress prefix %q is shorter than /%d", raw, MinIngressPrefixBits)
	}
	if entry.Mode > uint8(IngressPrefixModeRouted) {
		return IngressPrefix{}, fmt.Errorf("invalid ingress prefix mode %d", entry.Mode)
	}
	note := strings.TrimSpace(entry.Note)
	if len(note) > MaxIngressPrefixNoteLength {
		return IngressPrefix{}, fmt.Errorf("ingress prefix note exceeds %d bytes", MaxIngressPrefixNoteLength)
	}
	prefix = prefix.Masked()
	kind := IngressPrefixKindSubnet
	if prefix.Bits() == 32 {
		kind = IngressPrefixKindHost
	}
	return IngressPrefix{
		Prefix: prefix.String(),
		Kind:   uint8(kind),
		Mode:   entry.Mode,
		Note:   note,
	}, nil
}

// ValidateIngressPrefixSet normalizes a replacement set for memberID and
// enforces the control-plane matrix:
//
//   - per-member and per-network caps;
//   - no overlap with the network CIDR, relay addresses or any member host /32;
//   - no exact duplicate across members (nested prefixes stay allowed: the
//     owner writes them explicitly and LPM splits the traffic client-side).
//
// members must contain every member of the network, including memberID.
func ValidateIngressPrefixSet(
	networkCIDR string,
	members []*NetworkMember,
	memberID string,
	entries []IngressPrefix,
) ([]IngressPrefix, error) {
	normalized, err := NormalizeIngressPrefixes(entries)
	if err != nil {
		return nil, err
	}

	networkPrefix, networkErr := netip.ParsePrefix(strings.TrimSpace(networkCIDR))
	if networkErr == nil && networkPrefix.Addr().Is4() {
		networkPrefix = networkPrefix.Masked()
	}

	total := len(normalized)
	for _, member := range members {
		if member == nil || member.ID == memberID {
			continue
		}
		total += len(member.IngressPrefixes)
	}
	if total > MaxIngressPrefixesPerNetwork {
		return nil, fmt.Errorf("ingress prefixes per network exceed %d", MaxIngressPrefixesPerNetwork)
	}

	otherPrefixes := make(map[string]string) // prefix -> owner member ID
	for _, member := range members {
		if member == nil || member.ID == memberID {
			continue
		}
		for _, entry := range member.IngressPrefixes {
			otherPrefixes[entry.Prefix] = member.ID
		}
	}

	for _, entry := range normalized {
		prefix, err := netip.ParsePrefix(entry.Prefix)
		if err != nil {
			return nil, fmt.Errorf("invalid ingress prefix %q: %w", entry.Prefix, err)
		}
		// Identity addresses are checked before the network CIDR: every member
		// address lies inside the network, and the specific reason is the useful
		// one for the owner.
		for _, member := range members {
			if member == nil || member.IP == "" {
				continue
			}
			address, err := netip.ParseAddr(strings.TrimSpace(member.IP))
			if err != nil || !address.Is4() {
				continue
			}
			if !prefix.Contains(address) {
				continue
			}
			if member.IsRelay {
				return nil, fmt.Errorf("ingress prefix %s overlaps the relay address %s", entry.Prefix, address.String())
			}
			if member.ID == memberID {
				return nil, fmt.Errorf("ingress prefix %s overlaps the member's own address %s", entry.Prefix, address.String())
			}
			return nil, fmt.Errorf("ingress prefix %s overlaps member %s address %s", entry.Prefix, member.ID, address.String())
		}
		if networkErr == nil && networkPrefix.Addr().Is4() && prefixesOverlapIPv4(prefix, networkPrefix) {
			return nil, fmt.Errorf("ingress prefix %s overlaps the network CIDR %s", entry.Prefix, networkPrefix.String())
		}
		if owner, ok := otherPrefixes[entry.Prefix]; ok {
			return nil, fmt.Errorf("ingress prefix %s is already declared by member %s", entry.Prefix, owner)
		}
	}
	return normalized, nil
}

func prefixesOverlapIPv4(a, b netip.Prefix) bool {
	aStart, aEnd := ipv4PrefixRange(a)
	bStart, bEnd := ipv4PrefixRange(b)
	return aStart <= bEnd && bStart <= aEnd
}

func ipv4PrefixRange(prefix netip.Prefix) (uint32, uint32) {
	address := prefix.Masked().Addr().As4()
	start := uint32(address[0])<<24 | uint32(address[1])<<16 | uint32(address[2])<<8 | uint32(address[3])
	bits := prefix.Bits()
	if bits >= 32 {
		return start, start
	}
	hostMask := uint32(1)<<(32-bits) - 1
	return start, start | hostMask
}

func encodeIngressPrefixes(entries []IngressPrefix) string {
	if len(entries) == 0 {
		return ""
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return ""
	}
	return string(raw)
}

func decodeIngressPrefixes(raw string) []IngressPrefix {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var entries []IngressPrefix
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return nil
	}
	return entries
}
