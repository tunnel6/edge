//go:build linux

package relay

import (
	"errors"
	"strings"
	"syscall"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	logger "icool.io/yat/edge/pkg/log"
)

// legacyNFTTableName is the private nftables table the pre-1.5 kernel
// forwarder installed. The session switch creates no nftables state, so this
// table is always a leftover from an older binary.
const legacyNFTTableName = "yat_relay"

// cleanupLegacyKernelState removes kernel state that older relay strategies
// left behind: our WireGuard interfaces and the yat_relay nftables table.
// It runs once at startup, before any network is created. Failures are logged
// and never block the switch.
func cleanupLegacyKernelState(interfacePrefix string) {
	cleanupLegacyInterfaces(interfacePrefix)
	cleanupLegacyNFTTable()
}

// cleanupLegacyInterfaces deletes WireGuard interfaces carrying our prefix.
// Such interfaces are never created by the switch, so any match is stale.
func cleanupLegacyInterfaces(prefix string) {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		prefix = DefaultConfig().InterfacePrefix
	}
	prefixWithDash := prefix + "-"

	links, err := netlink.LinkList()
	if err != nil {
		logger.Warnf("relay: legacy interface cleanup skipped: %v", err)
		return
	}
	for _, link := range links {
		name := link.Attrs().Name
		if !strings.HasPrefix(name, prefixWithDash) {
			continue
		}
		logger.Infof("relay: removing stale WireGuard interface %s from a pre-1.5 run", name)
		if err := netlink.LinkDel(link); err != nil {
			logger.Warnf("relay: failed to remove stale interface %s: %v", name, err)
		}
	}
}

// cleanupLegacyNFTTable deletes the whole yat_relay table when it exists.
func cleanupLegacyNFTTable() {
	conn, err := nftables.New()
	if err != nil {
		logger.Warnf("relay: nftables cleanup skipped: %v", err)
		return
	}
	tables, err := conn.ListTables()
	if err != nil {
		logger.Warnf("relay: list nftables tables: %v", err)
		return
	}
	for _, table := range tables {
		if table.Name != legacyNFTTableName {
			continue
		}
		conn.DelTable(table)
		if err := conn.Flush(); err != nil && !errors.Is(err, syscall.ENOENT) {
			logger.Warnf("relay: delete stale nftables table %s: %v", legacyNFTTableName, err)
			return
		}
		logger.Infof("relay: removed stale nftables table %s from a pre-1.5 run", legacyNFTTableName)
		return
	}
}
