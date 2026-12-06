package certmgr

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// A complete, validated generation is made durable before changing live files.
// If publication is interrupted, the next reader finishes that generation.
// Keep backups outside the trust pool; they are only for operator recovery.
var materialMu sync.Mutex
var materialFiles = []string{"root-ca.crt", "edge-sub-ca.crt", "edge-sub-ca.key", "edge-tls.crt", "edge-tls.key"}

func materialMode(name string) os.FileMode {
	if filepath.Ext(name) == ".key" {
		return 0600
	}
	return 0644
}

func syncMaterialDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func readMaterialFiles(dir string) (map[string][]byte, error) {
	files := map[string][]byte{}
	for _, name := range materialFiles {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		files[name] = data
	}
	return files, nil
}

func validateCertificateMaterial(files map[string][]byte) error {
	for _, name := range materialFiles {
		if len(files[name]) == 0 {
			return fmt.Errorf("missing certificate material: %s", name)
		}
	}
	ca, err := NewEdgeCA(files["edge-sub-ca.key"], files["edge-sub-ca.crt"], files["root-ca.crt"])
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(files["edge-tls.crt"], files["edge-tls.key"])
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	if !IsMLDSA87(leaf) || leaf.IsCA {
		return fmt.Errorf("TLS leaf must use ML-DSA-87")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.rootCert)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(ca.subCACert)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

func recoverMaterialLocked(dir string) error {
	pending := filepath.Join(dir, ".pki-pending")
	if _, err := os.Stat(pending); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	files, err := readMaterialFiles(pending)
	if err != nil {
		return err
	}
	if err := validateCertificateMaterial(files); err != nil {
		return fmt.Errorf("pending PKI generation is invalid; restore its backup before starting: %w", err)
	}
	for _, name := range materialFiles {
		if err := writeFileAtomic(filepath.Join(dir, name), files[name], materialMode(name)); err != nil {
			return err
		}
	}
	if err := syncMaterialDir(dir); err != nil {
		return err
	}
	completed, err := os.MkdirTemp(dir, ".pki-completed-")
	if err != nil {
		return err
	}
	if err := os.Remove(completed); err != nil {
		return err
	}
	if err := os.Rename(pending, completed); err != nil {
		return err
	}
	if err := syncMaterialDir(dir); err != nil {
		return err
	}
	return os.RemoveAll(completed)
}

func readCertificateMaterial(dir string) (map[string][]byte, error) {
	materialMu.Lock()
	defer materialMu.Unlock()
	if err := recoverMaterialLocked(dir); err != nil {
		return nil, err
	}
	return readMaterialFiles(dir)
}

func publishCertificateMaterial(dir string, files map[string][]byte) error {
	if err := validateCertificateMaterial(files); err != nil {
		return err
	}
	materialMu.Lock()
	defer materialMu.Unlock()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := recoverMaterialLocked(dir); err != nil {
		return err
	}
	old, err := readMaterialFiles(dir)
	if err != nil {
		return err
	}
	for _, name := range materialFiles {
		if len(old[name]) == 0 {
			continue
		}
		backup, err := os.MkdirTemp(dir, ".pki-backup-")
		if err != nil {
			return err
		}
		for _, n := range materialFiles {
			if len(old[n]) > 0 {
				if err := writeFileAtomic(filepath.Join(backup, n), old[n], materialMode(n)); err != nil {
					return err
				}
			}
		}
		if err := syncMaterialDir(backup); err != nil {
			return err
		}
		break
	}
	stage, err := os.MkdirTemp(dir, ".pki-stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	for _, name := range materialFiles {
		if err := writeFileAtomic(filepath.Join(stage, name), files[name], materialMode(name)); err != nil {
			return err
		}
	}
	if err := syncMaterialDir(stage); err != nil {
		return err
	}
	if err := os.Rename(stage, filepath.Join(dir, ".pki-pending")); err != nil {
		return err
	}
	if err := syncMaterialDir(dir); err != nil {
		return err
	}
	return recoverMaterialLocked(dir)
}

func publishTLSRenewal(dir string, bundle *CertificateBundle, leaf *ServerCertResult) error {
	return publishCertificateMaterial(dir, map[string][]byte{
		"root-ca.crt": bundle.RootCACertPEM, "edge-sub-ca.crt": bundle.SubCACertPEM,
		"edge-sub-ca.key": bundle.SubCAKeyPEM, "edge-tls.crt": leaf.ChainPEM, "edge-tls.key": leaf.KeyPEM,
	})
}
