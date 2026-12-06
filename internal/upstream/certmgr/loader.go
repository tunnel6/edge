package certmgr

import (
	"fmt"
	"path/filepath"
)

// loadLocalCertificates 加载本地证书
// 支持两种模式:
// 1. 完整模式: TLS 证书 + Sub-CA + Root CA
// 2. Sub-CA 模式: 只有 Sub-CA + Root CA (TLS 证书待本地签发)
func loadLocalCertificates(certDir string) (*CertificateBundle, error) {
	tlsCertPath := filepath.Join(certDir, "edge-tls.crt")
	tlsKeyPath := filepath.Join(certDir, "edge-tls.key")
	subCACertPath := filepath.Join(certDir, "edge-sub-ca.crt")
	subCAKeyPath := filepath.Join(certDir, "edge-sub-ca.key")
	rootCACertPath := filepath.Join(certDir, "root-ca.crt")

	material, err := readCertificateMaterial(certDir)
	if err != nil {
		return nil, err
	}
	subCACertPEM, subCAKeyPEM := material["edge-sub-ca.crt"], material["edge-sub-ca.key"]
	rootCACertPEM := material["root-ca.crt"]
	tlsCertPEM, tlsKeyPEM := material["edge-tls.crt"], material["edge-tls.key"]

	// 解析 Sub-CA 和 Root CA
	subCACert, err := parseCertPEM(subCACertPEM)
	if err != nil {
		return nil, fmt.Errorf("parse sub CA cert: %w", err)
	}
	rootCACert, err := parseCertPEM(rootCACertPEM)
	if err != nil {
		return nil, fmt.Errorf("parse root CA cert: %w", err)
	}

	bundle := &CertificateBundle{
		TLSCertPath:    tlsCertPath,
		TLSKeyPath:     tlsKeyPath,
		SubCACertPath:  subCACertPath,
		SubCAKeyPath:   subCAKeyPath,
		RootCACertPath: rootCACertPath,
		SubCACertPEM:   subCACertPEM,
		SubCAKeyPEM:    subCAKeyPEM,
		RootCACertPEM:  rootCACertPEM,
		SubCACert:      subCACert,
		RootCACert:     rootCACert,
	}

	// 如果有 TLS 证书，解析它
	if len(tlsCertPEM) > 0 && len(tlsKeyPEM) > 0 {
		tlsCert, err := parseCertPEM(tlsCertPEM)
		if err != nil {
			return nil, fmt.Errorf("parse TLS cert: %w", err)
		}
		bundle.TLSCertPEM = tlsCertPEM
		bundle.TLSKeyPEM = tlsKeyPEM
		bundle.TLSCert = tlsCert
		bundle.ExpiresAt = tlsCert.NotAfter
	}

	return bundle, nil
}
