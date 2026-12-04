package server

import (
	"fmt"
	"net"
	"strings"

	fb "icool.io/yat/api/build/fb/golang/message"
	"icool.io/yat/edge/pkg/config"
	logger "icool.io/yat/edge/pkg/log"
)

// RelaySwitchCapability is the 1.5.0 data-plane capability. The Edge only relays
// through the per-network session switch, so a client that still compiles every
// member route onto a single relay peer (1.4.x) would silently break. The gate
// is enforced at Auth time because the wire protocol major is unchanged
// (plan §9 decision 1, §10 no mixed data planes).
const RelaySwitchCapability = "relay.switch"

// requiredClientCapabilities lists what the Edge demands from every client.
// Empty in tests that exercise protocol negotiation in isolation.
func requiredClientCapabilities() []string {
	return []string{RelaySwitchCapability}
}

// missingClientCapabilities returns required entries the client did not
// advertise (case-insensitive, surrounding whitespace ignored).
func missingClientCapabilities(req *fb.AuthRequest, required []string) []string {
	if req == nil || len(required) == 0 {
		return nil
	}
	announced := make(map[string]struct{}, req.CapabilitiesLength())
	for i := 0; i < req.CapabilitiesLength(); i++ {
		name := strings.ToLower(strings.TrimSpace(string(req.Capabilities(i))))
		if name != "" {
			announced[name] = struct{}{}
		}
	}
	missing := make([]string, 0, len(required))
	for _, name := range required {
		if _, ok := announced[strings.ToLower(strings.TrimSpace(name))]; !ok {
			missing = append(missing, name)
		}
	}
	return missing
}

// AUTH IDs and its legacy field defaults stay stable so protocol 1 clients can
// receive a useful rejection before any protocol 2 business ID is dispatched.
func negotiateSessionProtocol(protocol *Protocol, conn net.Conn, req *fb.AuthRequest, supported map[string]struct{}, requiredClient []string) (AuthNegotiationResult, bool) {
	required := make([]string, 0, req.RequiredFeaturesLength())
	for i := 0; i < req.RequiredFeaturesLength(); i++ {
		required = append(required, string(req.RequiredFeatures(i)))
	}
	requested := make([]string, 0, req.RequestedFeaturesLength())
	for i := 0; i < req.RequestedFeaturesLength(); i++ {
		requested = append(requested, string(req.RequestedFeatures(i)))
	}
	result := buildAuthNegotiationResult(req.ProtocolMajor(), req.ProtocolMinor(), required, requested, supported)
	// Client capability gate runs only when the wire protocol itself is usable:
	// a protocol mismatch is the more actionable rejection.
	if result.CompatibilityLevel != fb.CompatibilityLevelCOMPAT_INCOMPATIBLE {
		if missing := missingClientCapabilities(req, requiredClient); len(missing) > 0 {
			result.CompatibilityLevel = fb.CompatibilityLevelCOMPAT_INCOMPATIBLE
			result.ReasonCode = fb.CompatibilityReasonCodeINCOMPATIBLE_CAPABILITY_MISSING
			result.RejectedFeatures = missing
		}
	}
	if result.CompatibilityLevel != fb.CompatibilityLevelCOMPAT_INCOMPATIBLE {
		return result, true
	}
	var message string
	switch result.ReasonCode {
	case fb.CompatibilityReasonCodeINCOMPATIBLE_PROTOCOL_MAJOR_MISMATCH:
		message = fmt.Sprintf(
			"Client/Edge wire protocol mismatch: client %s protocol %d.%d, Edge %s requires protocol %d.%d. Use client and Edge builds with matching wire protocols.",
			string(req.ClientVersion()), req.ProtocolMajor(), req.ProtocolMinor(), config.Version, result.NegotiatedProtocolMajor, result.NegotiatedProtocolMinor,
		)
	case fb.CompatibilityReasonCodeINCOMPATIBLE_CAPABILITY_MISSING:
		message = fmt.Sprintf(
			"Client %s is missing required data-plane capabilities %v for Edge %s; upgrade to the 1.5.0 client (relay.switch).",
			string(req.ClientVersion()), result.RejectedFeatures, config.Version,
		)
	default:
		message = fmt.Sprintf("Required capabilities unavailable on Edge %s: %v; reason_code=%d", config.Version, result.RejectedFeatures, result.ReasonCode)
	}
	logger.Warnf("[Auth] %s", message)
	_ = protocol.SendAuthResponse(conn, false, "", message, uint32(fb.ErrorCodeAUTH_FAILED), &result)
	return result, false
}
