package certmgr

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
)

// RequireMLDSA87 returns an error unless pub is an ML-DSA-87 public key.
//
// The standalone Edge applies this guard to its local self-signed CA and
// device CSRs. Both the public key and its exact parameter set are checked;
// all signing stays within this Edge.
func RequireMLDSA87(pub crypto.PublicKey) error {
	if pub == nil {
		return fmt.Errorf("public key is missing")
	}
	key, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("unsupported public key type %T, ML-DSA-87 required", pub)
	}
	if params := key.Parameters(); params != mldsa.MLDSA87() {
		return fmt.Errorf("unsupported ML-DSA parameter set %s, ML-DSA-87 required", params)
	}
	return nil
}

// IsMLDSA87 reports whether cert carries an ML-DSA key and was ML-DSA-87 signed.
func IsMLDSA87(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	return RequireMLDSA87(cert.PublicKey) == nil && cert.SignatureAlgorithm == x509.MLDSA87
}

// NeedsAlgorithmMigration reports whether a loaded bundle predates the CNSA 2.0
// migration. Such bundles are still time-valid, so EnsureCertificate would
// otherwise reuse them and keep serving P-256 forever.
//
// A nil bundle means "no certificates on disk" and needs no migration: the
// normal bootstrap path runs. An empty root (bootstrap-only material) is also
// fine.
func NeedsAlgorithmMigration(b *CertificateBundle) bool {
	if b == nil {
		return false
	}
	if b.RootCACert != nil && !IsMLDSA87(b.RootCACert) {
		return true
	}
	if b.SubCACert != nil && !IsMLDSA87(b.SubCACert) {
		return true
	}
	if b.TLSCert != nil && !IsMLDSA87(b.TLSCert) {
		return true
	}
	return false
}

// appendMLDSA87PEM adds only ML-DSA-87 certificates from pemData to pool.
// Classical certificates are skipped so a stale edge-sub-ca.old.crt can never
// keep P-256 clients alive after the migration.
func appendMLDSA87PEM(pool *x509.CertPool, pemData []byte) int {
	added := 0
	for len(pemData) > 0 {
		var block *pem.Block
		block, pemData = pem.Decode(pemData)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !IsMLDSA87(cert) {
			continue
		}
		pool.AddCert(cert)
		added++
	}
	return added
}
