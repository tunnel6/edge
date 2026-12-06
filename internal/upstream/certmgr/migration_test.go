package certmgr

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestStandaloneRenewalPreservesRootAndExplicitMigrationBacksUp(t *testing.T) {
	cfg := &StandaloneBootstrapConfig{EdgeID: "edge-local", CertDir: t.TempDir(), PublicAddress: "[::1]:443"}
	first, err := StandaloneBootstrap(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.CACertPEM, mustRead(t, filepath.Join(cfg.CertDir, "root-ca.crt"))) {
		t.Fatal("standalone CA is not the self-signed trust root")
	}
	if err := first.CACert.CheckSignatureFrom(first.CACert); err != nil {
		t.Fatal(err)
	}
	cfg.RenewLeaf = true
	renewed, err := StandaloneBootstrap(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.CACertPEM, renewed.CACertPEM) || !bytes.Equal(first.CAKeyPEM, renewed.CAKeyPEM) {
		t.Fatal("leaf renewal replaced the CA")
	}
	if bytes.Equal(first.TLSCertPEM, renewed.TLSCertPEM) {
		t.Fatal("leaf did not renew")
	}
	// Explicit migration preserves database contents and retains previous keys.
	db := filepath.Join(cfg.CertDir, "edge.db")
	if err := os.WriteFile(db, []byte("keep-owners-devices-scopes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RotateStandaloneCA(cfg); err != nil {
		t.Fatal(err)
	}
	current, err := loadStandaloneCerts(cfg.CertDir)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(current.CACertPEM, first.CACertPEM) {
		t.Fatal("explicit rotation did not replace root")
	}
	if string(mustRead(t, db)) != "keep-owners-devices-scopes" {
		t.Fatal("rotation modified database")
	}
	backups, _ := filepath.Glob(filepath.Join(cfg.CertDir, ".pki-backup-*", "edge-sub-ca.key"))
	found := false
	for _, path := range backups {
		if bytes.Equal(mustRead(t, path), first.CAKeyPEM) {
			found = true
		}
	}
	if !found {
		t.Fatal("previous signing key was not backed up")
	}
}

func TestLegacyCAIsNeverSilentlyReplaced(t *testing.T) {
	cfg := &StandaloneBootstrapConfig{EdgeID: "legacy", CertDir: t.TempDir()}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "old"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	for name, data := range map[string][]byte{"root-ca.crt": cert, "edge-sub-ca.crt": cert, "edge-sub-ca.key": oldKey} {
		if err := os.WriteFile(filepath.Join(cfg.CertDir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := StandaloneBootstrap(cfg); err == nil {
		t.Fatal("legacy CA reused or replaced without explicit migration")
	}
	if !bytes.Equal(mustRead(t, filepath.Join(cfg.CertDir, "edge-sub-ca.key")), oldKey) {
		t.Fatal("startup changed old signing key")
	}
	if err := RotateStandaloneCA(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := loadStandaloneCerts(cfg.CertDir); err != nil {
		t.Fatal(err)
	}
}

func TestStandaloneMLDSAMTLSRetainsAuthorizationAndScopes(t *testing.T) {
	cfg := &StandaloneBootstrapConfig{EdgeID: "edge-auth", CertDir: t.TempDir()}
	result, err := StandaloneBootstrap(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := NewEdgeCA(result.CAKeyPEM, result.CACertPEM, result.CACertPEM)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{RoleOwner, RoleDevice} {
		t.Run(role, func(t *testing.T) {
			key, err := mldsa.GenerateKey(mldsa.MLDSA87())
			if err != nil {
				t.Fatal(err)
			}
			csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "user_999_device_attack"}}, key)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := ca.SignClientCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), "device-local", 24*time.Hour, []string{"network:one"}, EdgeAuthorization{EdgeID: cfg.EdgeID, Role: role})
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := parseCertPEM(signed.CertPEM)
			if err != nil {
				t.Fatal(err)
			}
			if leaf.Subject.CommonName != "device_device-local" {
				t.Fatal("CSR subject controlled signed device identity")
			}
			auth, err := ReadEdgeAuthorization(leaf, cfg.EdgeID)
			if err != nil || auth.Role != role {
				t.Fatalf("lost Edge authorization: %v %v", auth, err)
			}
			if _, err := ReadEdgeAuthorization(leaf, "other-edge"); err == nil {
				t.Fatal("cross-Edge role accepted")
			}
			if !reflect.DeepEqual(FindScopeExtension(leaf), []string{"network:one"}) {
				t.Fatal("lost scopes")
			}
			keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
			client, err := tls.X509KeyPair(signed.ChainPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
			if err != nil {
				t.Fatal(err)
			}
			bundle, err := loadLocalCertificates(cfg.CertDir)
			if err != nil {
				t.Fatal(err)
			}
			serverConfig, err := bundle.CreateTLSConfig()
			if err != nil {
				t.Fatal(err)
			}
			listener, err := tls.Listen("tcp", "127.0.0.1:0", serverConfig)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				tlsConn := conn.(*tls.Conn)
				if err := tlsConn.Handshake(); err != nil {
					done <- err
					return
				}
				state := tlsConn.ConnectionState()
				if len(state.PeerCertificates) == 0 {
					done <- fmt.Errorf("missing mTLS identity")
					return
				}
				_, err = conn.Write([]byte("ok"))
				done <- err
			}()
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(result.CACertPEM)
			conn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "localhost", Certificates: []tls.Certificate{client}})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			data := make([]byte, 2)
			if _, err := io.ReadFull(conn, data); err != nil {
				t.Fatal(err)
			}
			if string(data) != "ok" {
				t.Fatal("data mismatch")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStandalonePendingGenerationRecovery(t *testing.T) {
	cfg := &StandaloneBootstrapConfig{EdgeID: "recovery", CertDir: t.TempDir()}
	if _, err := StandaloneBootstrap(cfg); err != nil {
		t.Fatal(err)
	}
	replacement, err := newStandaloneMaterial(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(cfg.CertDir, ".pki-pending")
	if err := os.Mkdir(pending, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range replacement {
		if err := os.WriteFile(filepath.Join(pending, name), data, materialMode(name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cfg.CertDir, "edge-tls.crt"), replacement["edge-tls.crt"], 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadStandaloneCerts(cfg.CertDir); err != nil {
		t.Fatal(err)
	}
	for name, want := range replacement {
		if !bytes.Equal(mustRead(t, filepath.Join(cfg.CertDir, name)), want) {
			t.Fatal("mixed generation after recovery")
		}
	}
}
func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
