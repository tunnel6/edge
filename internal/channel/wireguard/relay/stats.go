package relay

// ForwarderStats holds a snapshot of aggregated forwarding counters for one
// network. Values are plain uint64 (not atomic) because this is a
// point-in-time copy.
type ForwarderStats struct {
	Forwarded uint64
	Dropped   uint64
	Errors    uint64
	// DroppedByReason breaks Dropped down by the switch's stable drop labels
	// (unknown_index, unknown_destination, no_endpoint, ratelimit, ...).
	DroppedByReason map[string]uint64
}

// PeerTrafficStats holds per-peer traffic counters.
type PeerTrafficStats struct {
	Bytes   uint64
	Packets uint64
	Dropped uint64
}

// PeerRateLimitInfo describes a configured per-peer egress rate limit.
type PeerRateLimitInfo struct {
	Rate uint64 // guaranteed bandwidth in bytes/sec
	Ceil uint64 // max burst bandwidth in bytes/sec
}
