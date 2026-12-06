package server

import (
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"icool.io/yat/edge/internal/upstream/certmgr"
	"icool.io/yat/edge/pkg/config"
)

// Run explicitly with OPENYAT_INTEROP_DIR, then run transport's ignored
// standalone_pair_against_go test using that directory. The handler, token
// verifier, CSR validation, local signer and TLS verifier are production code.
func TestStandaloneRustPairingInterop(t *testing.T) {
	dir := os.Getenv("OPENYAT_INTEROP_DIR")
	if dir == "" {
		t.Skip("requires OPENYAT_INTEROP_DIR and the Rust pairing test")
	}
	_, err := certmgr.StandaloneBootstrap(&certmgr.StandaloneBootstrapConfig{EdgeID: "interop", CertDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := certmgr.NewManager(&certmgr.ManagerConfig{CertDir: dir}).LoadCertificateBundle()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := bundle.CreateTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	timeout := time.AfterFunc(40*time.Second, func() { _ = listener.Close() })
	defer timeout.Stop()
	if err := os.WriteFile(filepath.Join(dir, "address"), []byte(listener.Addr().String()), 0600); err != nil {
		t.Fatal(err)
	}
	manager := NewPairingManager("")
	manager.RegisterTokenForRole("interop-device", certmgr.RoleDevice)
	server := &Server{config: &config.Config{Node: config.NodeConfig{ID: "interop"}}, pairTokenVerifier: manager, certIssuer: NewClientCertIssuer(bundle)}
	for i := 0; i < 2; i++ {
		if tcp, ok := listener.(interface{ SetDeadline(time.Time) error }); ok {
			_ = tcp.SetDeadline(time.Now().Add(45 * time.Second))
		}
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		tlsConn := conn.(*tls.Conn)
		if err := tlsConn.Handshake(); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		if i == 0 {
			server.handleCertRequestOnly(tlsConn)
		} else {
			state := tlsConn.ConnectionState()
			if len(state.PeerCertificates) == 0 {
				t.Fatal("Rust did not present the issued identity")
			}
			auth, err := certmgr.ReadEdgeAuthorization(state.PeerCertificates[0], "interop")
			if err != nil || auth.Role != certmgr.RoleDevice {
				t.Fatalf("signed authorization: %v %v", auth, err)
			}
			if _, err := fmt.Fprint(conn, "paired\n"); err != nil {
				t.Fatal(err)
			}
		}
		_ = conn.Close()
	}
}
