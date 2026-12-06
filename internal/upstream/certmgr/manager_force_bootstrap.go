package certmgr

import (
	"context"
	"fmt"
	"strings"

	"icool.io/yat/edge/pkg/config"
	logger "icool.io/yat/edge/pkg/log"
)

// forceBootstrapCertificate renews the TLS leaf while preserving the local CA.
func (m *Manager) forceBootstrapCertificate(_ context.Context) error {
	edgeID := strings.TrimSpace(m.config.NodeID)
	if edgeID == "" {
		// Try to load from file
		if loaded, err := config.LoadEdgeID(m.config.CertDir); err == nil && loaded != "" {
			edgeID = loaded
		} else {
			return fmt.Errorf("edge_id not available for certificate regeneration")
		}
	}

	logger.Infof("[oss] force bootstrap: renewing TLS certificate with the existing CA for edge_id=%s", edgeID)

	cfg := &StandaloneBootstrapConfig{
		EdgeID:        edgeID,
		CertDir:       m.config.CertDir,
		PublicAddress: m.config.PublicAddress,
		CustomDomain:  m.config.CustomDomain,
		RenewLeaf:     true,
	}

	if _, err := StandaloneBootstrap(cfg); err != nil {
		return fmt.Errorf("standalone force bootstrap failed: %w", err)
	}

	if err := config.SaveEdgeID(m.config.CertDir, edgeID); err != nil {
		logger.Warnf("[oss] failed to save edge_id after force bootstrap: %v", err)
	}

	logger.Infof("[oss] force bootstrap completed for edge_id=%s", edgeID)
	return nil
}
