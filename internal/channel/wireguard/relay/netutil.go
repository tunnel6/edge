package relay

import (
	"fmt"
	"net"
	"strings"
)

// firstUsableIP returns the first usable host IP in the CIDR (network + 1).
func firstUsableIP(cidr string) (string, error) {
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", err
	}
	ip = ip.To4()
	if ip == nil {
		return "", fmt.Errorf("only IPv4 supported")
	}
	// Increment to get first host address
	ip[3]++
	return ip.String(), nil
}

// endpointWithPort joins a public host with a port, returning "" when either
// side is unusable.
func endpointWithPort(host string, port int) string {
	host = strings.TrimSpace(host)
	if host == "" || port <= 0 {
		return ""
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", port))
}

func cloneUDPAddr(value *net.UDPAddr) *net.UDPAddr {
	if value == nil {
		return nil
	}
	return &net.UDPAddr{IP: append(net.IP(nil), value.IP...), Port: value.Port, Zone: value.Zone}
}

// shortKey returns the first 8 chars of a public key for log readability.
func shortKey(publicKey string) string {
	if len(publicKey) > 8 {
		return publicKey[:8] + "…"
	}
	return publicKey
}
