package certmgr

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"path/filepath"
	"time"
)

// OpenYAT has one local, self-signed CA. The legacy sub-ca file names are
// retained for compatibility with the tunnel, not a second issuing authority.
type StandaloneBootstrapConfig struct {
	EdgeID, CertDir, PublicAddress, CustomDomain string
	RenewLeaf                                    bool
}
type StandaloneBootstrapResult struct {
	CACertPath, CAKeyPath, TLSCertPath, TLSKeyPath string
	CACertPEM, CAKeyPEM, TLSCertPEM, TLSKeyPEM     []byte
	CACert, TLSCert                                *x509.Certificate
	ExpiresAt                                      time.Time
}

func StandaloneBootstrap(cfg *StandaloneBootstrapConfig) (*StandaloneBootstrapResult, error) {
	if cfg == nil || cfg.EdgeID == "" || cfg.CertDir == "" {
		return nil, fmt.Errorf("edge_id and cert_dir are required")
	}
	files, err := readCertificateMaterial(cfg.CertDir)
	if err != nil {
		return nil, err
	}
	existing := false
	for _, name := range materialFiles {
		existing = existing || len(files[name]) > 0
	}
	if existing {
		ca, err := NewEdgeCA(files["edge-sub-ca.key"], files["edge-sub-ca.crt"], files["root-ca.crt"])
		if err != nil {
			return nil, fmt.Errorf("existing local CA cannot be reused; stop Edge and run 'edge cert migrate' (backups and re-pairing required): %w", err)
		}
		if !cfg.RenewLeaf && validateCertificateMaterial(files) == nil {
			return standaloneResult(cfg.CertDir, files)
		}
		leaf, err := ca.SignServerCert(&ServerCertRequest{EdgeID: cfg.EdgeID, PublicAddress: cfg.PublicAddress, CustomDomain: cfg.CustomDomain})
		if err != nil {
			return nil, err
		}
		files["edge-tls.crt"], files["edge-tls.key"] = leaf.ChainPEM, leaf.KeyPEM
	} else {
		files, err = newStandaloneMaterial(cfg)
		if err != nil {
			return nil, err
		}
	}
	if err := publishCertificateMaterial(cfg.CertDir, files); err != nil {
		return nil, err
	}
	return standaloneResult(cfg.CertDir, files)
}

// RotateStandaloneCA is deliberately separate from startup and leaf renewal.
// The caller must stop the Edge. publishCertificateMaterial backs up every
// previous certificate/key before publishing the new trust root. Device IDs,
// Owner/Device configuration, scope data and the database are preserved.
func RotateStandaloneCA(cfg *StandaloneBootstrapConfig) error {
	if cfg == nil || cfg.CertDir == "" || cfg.EdgeID == "" {
		return fmt.Errorf("edge_id and cert_dir are required")
	}
	files, err := newStandaloneMaterial(cfg)
	if err != nil {
		return err
	}
	return publishCertificateMaterial(cfg.CertDir, files)
}

func newStandaloneMaterial(cfg *StandaloneBootstrapConfig) (map[string][]byte, error) {
	_, _, cert, key, err := generateCA(cfg.EdgeID)
	if err != nil {
		return nil, err
	}
	ca, err := NewEdgeCA(key, cert, cert)
	if err != nil {
		return nil, err
	}
	leaf, err := ca.SignServerCert(&ServerCertRequest{EdgeID: cfg.EdgeID, PublicAddress: cfg.PublicAddress, CustomDomain: cfg.CustomDomain})
	if err != nil {
		return nil, err
	}
	return map[string][]byte{"root-ca.crt": cert, "edge-sub-ca.crt": cert, "edge-sub-ca.key": key, "edge-tls.crt": leaf.ChainPEM, "edge-tls.key": leaf.KeyPEM}, nil
}

func loadStandaloneCerts(dir string) (*StandaloneBootstrapResult, error) {
	files, err := readCertificateMaterial(dir)
	if err != nil {
		return nil, err
	}
	if err := validateCertificateMaterial(files); err != nil {
		return nil, err
	}
	return standaloneResult(dir, files)
}
func standaloneResult(dir string, files map[string][]byte) (*StandaloneBootstrapResult, error) {
	ca, err := parseCertPEM(files["edge-sub-ca.crt"])
	if err != nil {
		return nil, err
	}
	leaf, err := parseCertPEM(files["edge-tls.crt"])
	if err != nil {
		return nil, err
	}
	return &StandaloneBootstrapResult{CACertPath: filepath.Join(dir, "edge-sub-ca.crt"), CAKeyPath: filepath.Join(dir, "edge-sub-ca.key"), TLSCertPath: filepath.Join(dir, "edge-tls.crt"), TLSKeyPath: filepath.Join(dir, "edge-tls.key"), CACertPEM: files["edge-sub-ca.crt"], CAKeyPEM: files["edge-sub-ca.key"], TLSCertPEM: files["edge-tls.crt"], TLSKeyPEM: files["edge-tls.key"], CACert: ca, TLSCert: leaf, ExpiresAt: leaf.NotAfter}, nil
}
func generateCA(edgeID string) (*mldsa.PrivateKey, *x509.Certificate, []byte, []byte, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, nil, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: fmt.Sprintf("yat-edge-%s-ca", edgeID), Organization: []string{"YAT Edge"}}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(10 * 365 * 24 * time.Hour), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return key, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

func parseCertPEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("invalid certificate PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}
