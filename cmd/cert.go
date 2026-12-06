package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"icool.io/yat/edge/internal/daemon"
	"icool.io/yat/edge/internal/upstream/certmgr"
	"icool.io/yat/edge/pkg/config"
)

func init() {
	certCmd := &cobra.Command{Use: "cert", Short: "Manage the local OpenYAT CA"}
	migrate := &cobra.Command{
		Use: "migrate", Short: "Back up and rotate the stopped Edge's local CA to ML-DSA-87",
		Long: "Stop Edge first. This rotates its trust root, preserving the database and device configuration. All clients must pair again; regenerate pairing tokens after restarting Edge.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ack, _ := cmd.Flags().GetBool("acknowledge-repairing")
			if !ack {
				return fmt.Errorf("CA rotation invalidates existing client certificates; use --acknowledge-repairing to confirm re-pairing every client")
			}
			running, _, err := daemon.New(pidFile).Status()
			if err != nil {
				return fmt.Errorf("cannot establish that Edge is stopped: %w", err)
			}
			if running {
				return fmt.Errorf("stop Edge before rotating its CA")
			}
			cfg, err := config.LoadConfig(configFile)
			if err != nil {
				return err
			}
			if strings.TrimSpace(dataDir) != "" {
				cfg.DataDir = strings.TrimSpace(dataDir)
			}
			edgeID := cfg.Node.ID
			if edgeID == "" {
				edgeID, err = config.LoadEdgeID(cfg.GetDataDir())
				if err != nil {
					return err
				}
			}
			if edgeID == "" {
				return fmt.Errorf("existing Edge ID is required; initialize Edge before migration")
			}
			if err := certmgr.RotateStandaloneCA(&certmgr.StandaloneBootstrapConfig{EdgeID: edgeID, CertDir: cfg.GetDataDir(), PublicAddress: cfg.Node.PublicAddress, CustomDomain: cfg.Channel.GetCustomDomain()}); err != nil {
				return err
			}
			fmt.Printf("Local CA rotated to ML-DSA-87. Previous certificates/keys are in %s/.pki-backup-*. Restart Edge, generate fresh pairing tokens and pair all clients again.\n", cfg.GetDataDir())
			return nil
		},
	}
	migrate.Flags().Bool("acknowledge-repairing", false, "Acknowledge that every client must pair again after CA rotation")
	migrate.Flags().StringVarP(&configFile, "config", "c", "", "config file path")
	migrate.Flags().StringVar(&pidFile, "pid-file", daemon.DefaultPidFile, "Edge pid file path")
	certCmd.AddCommand(migrate)
	rootCmd.AddCommand(certCmd)
}
