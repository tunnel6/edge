package wireguard

import (
	"strings"
	"testing"
)

const ingressFixtureNetworkCIDR = "10.24.0.0/16"

func ingressFixtureMembers() []*NetworkMember {
	return []*NetworkMember{
		{ID: "relay-1", NetworkID: "net-1", IP: "10.24.0.1", IsRelay: true},
		{ID: "member-a", NetworkID: "net-1", IP: "10.24.0.2"},
		{ID: "member-b", NetworkID: "net-1", IP: "10.24.0.3"},
	}
}

// twelveIngressPrefixes is the M5 acceptance fixture: a real peer declaring
// twelve prefixes (host and subnet kinds mixed, one entry with host bits set).
func twelveIngressPrefixes() []IngressPrefix {
	return []IngressPrefix{
		{Prefix: "172.17.1.129/29", Mode: 0, Note: " docker bridge "},
		{Prefix: "172.17.1.128/29", Mode: 0}, // duplicate after masking
		{Prefix: "192.168.50.7/32", Mode: 1},
		{Prefix: "10.99.0.0/16", Mode: 0},
		{Prefix: "100.64.12.0/22", Mode: 0},
		{Prefix: "192.168.100.0/24", Mode: 0},
		{Prefix: "198.18.0.0/15", Mode: 1},
		{Prefix: "203.0.113.10/32", Mode: 1},
		{Prefix: "10.201.32.0/20", Mode: 0},
		{Prefix: "172.20.10.0/28", Mode: 0},
		{Prefix: "192.0.2.0/24", Mode: 1},
		{Prefix: "198.51.100.0/24", Mode: 1},
	}
}

func TestNormalizeIngressPrefixesCanonicalizesDedupesAndSorts(t *testing.T) {
	normalized, err := NormalizeIngressPrefixes(twelveIngressPrefixes())
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if len(normalized) != 11 {
		t.Fatalf("normalized entries = %d, want 11 (masked duplicate removed)", len(normalized))
	}
	// Host bits must be masked off and the first note retained on the survivor.
	var canonical *IngressPrefix
	for i := range normalized {
		if normalized[i].Prefix == "172.17.1.128/29" {
			canonical = &normalized[i]
		}
	}
	if canonical == nil || canonical.Note != "docker bridge" {
		t.Fatalf("canonical entry = %+v", canonical)
	}
	if canonical.Kind != uint8(IngressPrefixKindSubnet) {
		t.Fatalf("subnet kind = %d", canonical.Kind)
	}
	for _, entry := range normalized {
		if entry.Prefix == "192.168.50.7/32" || entry.Prefix == "203.0.113.10/32" {
			if entry.Kind != uint8(IngressPrefixKindHost) {
				t.Fatalf("host kind for %s = %d", entry.Prefix, entry.Kind)
			}
		}
		if entry.Prefix < normalized[0].Prefix {
			t.Fatalf("entries are not sorted: %s < %s", entry.Prefix, normalized[0].Prefix)
		}
	}
}

func TestNormalizeIngressPrefixesRejectsInvalidEntries(t *testing.T) {
	cases := map[string][]IngressPrefix{
		"empty":     {{Prefix: "   "}},
		"malformed": {{Prefix: "not-a-prefix"}},
		"ipv6":      {{Prefix: "fd00::/64"}},
		"too short": {{Prefix: "10.0.0.0/7"}},
		"bad mode":  {{Prefix: "172.17.0.0/16", Mode: 2}},
		"long note": {{Prefix: "172.17.0.0/16", Note: strings.Repeat("x", MaxIngressPrefixNoteLength+1)}},
		"too many":  make([]IngressPrefix, MaxIngressPrefixesPerMember+1),
	}
	for name, entries := range cases {
		if _, err := NormalizeIngressPrefixes(entries); err == nil {
			t.Fatalf("%s: expected rejection", name)
		}
	}
}

func TestValidateIngressPrefixSetRejectsConflicts(t *testing.T) {
	cases := []struct {
		name    string
		entries []IngressPrefix
		want    string
	}{
		{
			name:    "network CIDR overlap",
			entries: []IngressPrefix{{Prefix: "10.24.3.0/24"}},
			want:    "overlaps the network CIDR",
		},
		{
			name:    "relay address overlap",
			entries: []IngressPrefix{{Prefix: "10.24.0.1/32"}},
			want:    "overlaps the relay address",
		},
		{
			name:    "own address overlap",
			entries: []IngressPrefix{{Prefix: "10.24.0.2/32"}},
			want:    "overlaps the member's own address",
		},
		{
			name:    "other member address overlap",
			entries: []IngressPrefix{{Prefix: "10.24.0.3/32"}},
			want:    "overlaps member member-b address",
		},
		{
			name:    "broader cover of member address",
			entries: []IngressPrefix{{Prefix: "10.24.0.0/24"}},
			want:    "overlaps",
		},
	}
	members := ingressFixtureMembers()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateIngressPrefixSet(ingressFixtureNetworkCIDR, members, "member-a", tc.entries)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestValidateIngressPrefixSetRejectsDuplicateAcrossMembers(t *testing.T) {
	members := ingressFixtureMembers()
	members[2].IngressPrefixes = []IngressPrefix{{Prefix: "172.17.0.0/16"}}
	if _, err := ValidateIngressPrefixSet(ingressFixtureNetworkCIDR, members, "member-a", []IngressPrefix{{Prefix: "172.17.0.0/16"}}); err == nil ||
		!strings.Contains(err.Error(), "already declared by member member-b") {
		t.Fatalf("duplicate error = %v", err)
	}
}

func TestValidateIngressPrefixSetAllowsNestedHostAndSubnet(t *testing.T) {
	members := ingressFixtureMembers()
	members[2].IngressPrefixes = []IngressPrefix{{Prefix: "172.17.0.0/16"}}
	validated, err := ValidateIngressPrefixSet(ingressFixtureNetworkCIDR, members, "member-a", []IngressPrefix{
		{Prefix: "172.17.1.128/29"},
		{Prefix: "192.168.0.0/16"}, // overlaps an Edge host subnet: allowed by design (I1)
	})
	if err != nil {
		t.Fatalf("nested prefixes rejected: %v", err)
	}
	if len(validated) != 2 {
		t.Fatalf("validated = %d, want 2", len(validated))
	}
}

func TestValidateIngressPrefixSetEnforcesCounts(t *testing.T) {
	members := ingressFixtureMembers()
	tooMany := make([]IngressPrefix, MaxIngressPrefixesPerMember+1)
	for i := range tooMany {
		tooMany[i] = IngressPrefix{Prefix: "172.16.0.0/16"}
	}
	if _, err := ValidateIngressPrefixSet(ingressFixtureNetworkCIDR, members, "member-a", tooMany); err == nil {
		t.Fatal("per-member cap not enforced")
	}

	// Fill the network cap with prefixes owned by another member.
	networkFull := ingressFixtureMembers()
	for i := 0; i < MaxIngressPrefixesPerNetwork; i++ {
		networkFull[2].IngressPrefixes = append(networkFull[2].IngressPrefixes, IngressPrefix{
			Prefix: "198.51.100.0/24",
		})
	}
	if _, err := ValidateIngressPrefixSet(ingressFixtureNetworkCIDR, networkFull, "member-a", []IngressPrefix{{Prefix: "203.0.113.0/24"}}); err == nil ||
		!strings.Contains(err.Error(), "per network exceed") {
		t.Fatalf("network cap error = %v", err)
	}
}

func TestIngressPrefixPersistenceRoundTrip(t *testing.T) {
	entries := []IngressPrefix{{Prefix: "172.17.0.0/16", Kind: 1, Mode: 1, Note: "lab"}}
	encoded := encodeIngressPrefixes(entries)
	decoded := decodeIngressPrefixes(encoded)
	if len(decoded) != 1 || decoded[0] != entries[0] {
		t.Fatalf("decoded = %+v", decoded)
	}
	if encodeIngressPrefixes(nil) != "" || decodeIngressPrefixes("") != nil {
		t.Fatal("empty ingress prefixes must round-trip as empty")
	}
	if decodeIngressPrefixes("not-json") != nil {
		t.Fatal("corrupt ingress prefixes must decode as empty")
	}
}

func TestUpdateMemberIngressReplacesDeclarations(t *testing.T) {
	mm := newJoinFixture()
	member, err := mm.JoinNetwork(&JoinNetworkRequest{
		MemberID: "member-1", NetworkID: "net1", ClientID: "device-a",
		PublicKey: "IGYpnCCyZzdQinF1VI+lkNUVfkrXUe53ptWFS2izmSo=",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mm.JoinNetwork(&JoinNetworkRequest{
		MemberID: "relay-1", NetworkID: "net1", ClientID: "device-r", IsRelay: true,
		PublicKey: "x8ABrq5+cQiOV7p2VzAC1HNCcsI2+GxOWbO5AjtF4Ao=",
	}); err != nil {
		t.Fatal(err)
	}

	// A declaration takes effect immediately; normalization still applies.
	if err := mm.UpdateMemberIngress(member.ID, twelveIngressPrefixes()); err != nil {
		t.Fatalf("update: %v", err)
	}
	if len(member.IngressPrefixes) != 11 {
		t.Fatalf("stored entries = %d, want 11", len(member.IngressPrefixes))
	}

	// The next update replaces the whole set instead of merging into it.
	replacement := []IngressPrefix{
		{Prefix: "172.20.10.0/28"},
		{Prefix: "172.30.0.0/16", Mode: 1},
	}
	if err := mm.UpdateMemberIngress(member.ID, replacement); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if len(member.IngressPrefixes) != 2 {
		t.Fatalf("stored entries = %d, want 2", len(member.IngressPrefixes))
	}
	for _, entry := range member.IngressPrefixes {
		if entry.Prefix == "172.17.1.128/29" {
			t.Fatal("previous declaration survived the replacement")
		}
	}

	// Relay members never declare ingress prefixes.
	if err := mm.UpdateMemberIngress("relay-1", replacement); err == nil {
		t.Fatal("relay member ingress update must be rejected")
	}
}
