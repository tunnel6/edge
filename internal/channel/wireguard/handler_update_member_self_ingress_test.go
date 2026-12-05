package wireguard

import (
	"testing"

	flatbuffers "github.com/google/flatbuffers/go"
	fb "icool.io/yat/api/build/fb/golang/message"
)

type selfIngressCoordinator struct {
	HandlerCoordinator
	network      *Network
	member       *NetworkMember
	ingressCalls int
	memberCalls  int
	lastIngress  []IngressPrefix
}

func (c *selfIngressCoordinator) GetNetwork(string) (*Network, error) {
	return c.network, nil
}

func (c *selfIngressCoordinator) GetClientMember(string, string) (*NetworkMember, error) {
	return c.member, nil
}

func (c *selfIngressCoordinator) GetNetworkOverview(string) (*NetworkOverview, error) {
	return &NetworkOverview{Network: c.network}, nil
}

func (c *selfIngressCoordinator) UpdateMember(string, string, string) error {
	c.memberCalls++
	return nil
}

func (c *selfIngressCoordinator) UpdateMemberIngress(_ string, entries []IngressPrefix) error {
	c.ingressCalls++
	c.lastIngress = append([]IngressPrefix(nil), entries...)
	return nil
}

func buildUpdateMemberRequest(
	t *testing.T,
	networkID, memberID, newIP, newHostname string,
	replaceIngress bool,
	prefixes []*fb.IngressPrefixV1T,
) *fb.Message {
	t.Helper()
	builder := flatbuffers.NewBuilder(256)
	message := (&fb.MessageT{
		Header: &fb.MessageHeaderT{Type: fb.MessageTypeWG_UPDATE_MEMBER, Seq: 1},
		Body: &fb.MessageBodyT{
			Type: fb.MessageBodyWGUpdateMemberRequest,
			Value: &fb.WGUpdateMemberRequestT{
				NetworkId:       networkID,
				MemberId:        memberID,
				NewIp:           newIP,
				NewHostname:     newHostname,
				IngressPrefixes: prefixes,
				ReplaceIngress:  replaceIngress,
			},
		},
	}).Pack(builder)
	builder.Finish(message)
	return fb.GetRootAsMessage(builder.FinishedBytes(), 0)
}

func TestHandleUpdateMemberAllowsSelfDeclaredIngressOnly(t *testing.T) {
	coordinator := &selfIngressCoordinator{
		network: &Network{ID: "net-1", CIDR: ingressFixtureNetworkCIDR, OwnerUserID: "device:owner"},
		member: &NetworkMember{
			ID: "member-a", NetworkID: "net-1", ClientID: "device-a",
			IP: "10.24.0.2", Status: MemberStatusActive,
		},
	}
	handler := NewWireGuardHandler(coordinator, nil, nil, "edge", nil)
	ctx := HandlerSession{Conn: &pathReceiptConn{}, UserID: "device:device-a", DeviceID: "device-a"}

	request := buildUpdateMemberRequest(t, "net-1", "member-a", "", "", true,
		[]*fb.IngressPrefixV1T{{Prefix: "172.17.0.0/16", Mode: 1, Note: "docker"}})
	if err := handler.HandleUpdateMember(ctx, request); err != nil {
		t.Fatalf("self ingress update rejected: %v", err)
	}
	if coordinator.ingressCalls != 1 || coordinator.memberCalls != 0 {
		t.Fatalf("self ingress side effects: ingress=%d member=%d",
			coordinator.ingressCalls, coordinator.memberCalls)
	}
	if len(coordinator.lastIngress) != 1 || coordinator.lastIngress[0].Prefix != "172.17.0.0/16" ||
		coordinator.lastIngress[0].Mode != 1 || coordinator.lastIngress[0].Note != "docker" {
		t.Fatalf("self ingress entries = %+v", coordinator.lastIngress)
	}
}

func TestHandleUpdateMemberRejectsNonOwnerExcessScope(t *testing.T) {
	cases := []struct {
		name           string
		targetMember   string
		newIP          string
		newHostname    string
		replaceIngress bool
		member         *NetworkMember
	}{
		{
			name: "IP change", targetMember: "member-a", newIP: "10.24.0.9", replaceIngress: true,
			member: &NetworkMember{ID: "member-a", NetworkID: "net-1", ClientID: "device-a", IP: "10.24.0.2", Status: MemberStatusActive},
		},
		{
			name: "hostname change", targetMember: "member-a", newHostname: "renamed", replaceIngress: true,
			member: &NetworkMember{ID: "member-a", NetworkID: "net-1", ClientID: "device-a", IP: "10.24.0.2", Status: MemberStatusActive},
		},
		{
			name: "no replacement flag", targetMember: "member-a",
			member: &NetworkMember{ID: "member-a", NetworkID: "net-1", ClientID: "device-a", IP: "10.24.0.2", Status: MemberStatusActive},
		},
		{
			name: "another member", targetMember: "member-b", replaceIngress: true,
			member: &NetworkMember{ID: "member-a", NetworkID: "net-1", ClientID: "device-a", IP: "10.24.0.2", Status: MemberStatusActive},
		},
		{
			name: "removed membership", targetMember: "member-a", replaceIngress: true,
			member: &NetworkMember{ID: "member-a", NetworkID: "net-1", ClientID: "device-a", IP: "10.24.0.2", Status: MemberStatusRemoved},
		},
		{
			name: "unknown caller", targetMember: "member-a", replaceIngress: true,
			member: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			coordinator := &selfIngressCoordinator{
				network: &Network{ID: "net-1", CIDR: ingressFixtureNetworkCIDR, OwnerUserID: "device:owner"},
				member:  tc.member,
			}
			handler := NewWireGuardHandler(coordinator, nil, nil, "edge", nil)
			ctx := HandlerSession{Conn: &pathReceiptConn{}, UserID: "device:device-a", DeviceID: "device-a"}

			request := buildUpdateMemberRequest(t, "net-1", tc.targetMember,
				tc.newIP, tc.newHostname, tc.replaceIngress,
				[]*fb.IngressPrefixV1T{{Prefix: "172.17.0.0/16"}})
			if err := handler.HandleUpdateMember(ctx, request); err == nil {
				t.Fatalf("non-owner request accepted")
			}
			if coordinator.ingressCalls != 0 || coordinator.memberCalls != 0 {
				t.Fatalf("rejected request mutated state: ingress=%d member=%d",
					coordinator.ingressCalls, coordinator.memberCalls)
			}
		})
	}
}

func TestHandleUpdateMemberKeepsOwnerIdentityControl(t *testing.T) {
	ownerMember := &NetworkMember{
		ID: "member-a", NetworkID: "net-1", ClientID: "device-a",
		IP: "10.24.0.2", Status: MemberStatusActive,
	}
	coordinator := &selfIngressCoordinator{
		network: &Network{ID: "net-1", CIDR: ingressFixtureNetworkCIDR, OwnerUserID: "device:owner"},
		member:  ownerMember,
	}
	handler := NewWireGuardHandler(coordinator, nil, nil, "edge", nil)
	ctx := HandlerSession{Conn: &pathReceiptConn{}, UserID: "device:owner", DeviceID: "device-owner"}

	request := buildUpdateMemberRequest(t, "net-1", "member-a", "10.24.0.9", "", false, nil)
	if err := handler.HandleUpdateMember(ctx, request); err != nil {
		t.Fatalf("owner address update rejected: %v", err)
	}
	if coordinator.memberCalls != 1 || coordinator.ingressCalls != 0 {
		t.Fatalf("owner update side effects: member=%d ingress=%d",
			coordinator.memberCalls, coordinator.ingressCalls)
	}
}
