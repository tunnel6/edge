package relay

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// loadOrGenerateRelayKey loads the relay private key of one network from
// keyDir, generating and persisting it on first use. An empty keyDir disables
// persistence, so every call returns a fresh key.
//
// The filename is derived from the network ID only, so the key survives
// restarts of the relay node and stays stable across forwarder strategies.
func loadOrGenerateRelayKey(keyDir, networkID string) (wgtypes.Key, error) {
	if keyDir == "" {
		return wgtypes.GeneratePrivateKey()
	}

	keyPath := filepath.Join(keyDir, networkID+".key")

	data, err := os.ReadFile(keyPath)
	if err == nil && len(data) > 0 {
		return wgtypes.ParseKey(string(data))
	}

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return wgtypes.Key{}, err
	}

	if err := os.WriteFile(keyPath, []byte(key.String()), 0600); err != nil {
		return wgtypes.Key{}, fmt.Errorf("persist key: %w", err)
	}
	return key, nil
}
