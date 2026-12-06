package certmgr

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"path/filepath"
	"time"

	logger "icool.io/yat/edge/pkg/log"
)

// Struct
type CertificateBundle struct {
	TLSCertPath    string
	TLSKeyPath     string
	SubCACertPath  string
	SubCAKeyPath   string
	RootCACertPath string

	TLSCertPEM    []byte
	TLSKeyPEM     []byte
	SubCACertPEM  []byte
	SubCAKeyPEM   []byte
	RootCACertPEM []byte

	// Parse
	TLSCert    *x509.Certificate
	SubCACert  *x509.Certificate
	RootCACert *x509.Certificate

	ExpiresAt time.Time

	// Config
	AssignedDomain string

	edgeCA *EdgeCA
}

// Check
func (b *CertificateBundle) IsValid() bool {
	if b.TLSCert == nil {
		return false
	}
	return isCertValid(b.TLSCert)
}

// Check
func (b *CertificateBundle) NeedsRenewal(threshold time.Duration) bool {
	if b.TLSCert == nil {
		return true
	}
	return time.Until(b.TLSCert.NotAfter) < threshold
}

// Create

func (b *CertificateBundle) CreateTLSConfig() (*tls.Config, error) {
	if b == nil {
		return nil, fmt.Errorf("certificate bundle is nil")
	}
	if b.TLSCert == nil || len(b.TLSCertPEM) == 0 || len(b.TLSKeyPEM) == 0 {
		return nil, fmt.Errorf("TLS certificate or key is missing from certificate bundle")
	}
	cert, err := b.LoadCurrentTLSCertificate()
	if err != nil {
		return nil, fmt.Errorf("load current TLS key pair: %w", err)
	}

	// Only the configured root is a trust anchor.
	clientCAPool, err := b.buildClientCAPool()
	if err != nil {
		return nil, fmt.Errorf("build client CA pool: %w", err)
	}

	// 动态加载服务端 TLS 证书的公共函数
	getServerCert := func() (*tls.Certificate, error) {
		current, loadErr := b.LoadCurrentTLSCertificate()
		if loadErr != nil {
			return nil, fmt.Errorf("load runtime TLS certificate: %w", loadErr)
		}
		return &current, nil
	}

	// VerifyPeerCertificate 公共逻辑：对已提供的客户端证书做正确验证
	// 安全模型: RequestClientCert（可选） + 应用层鉴权
	//   - 无证书: 允许连接（应用层仅放行 CERT_REQUEST）
	//   - 有证书: 必须通过 CA 链验证，失败则拒绝
	verifyPeerCert := func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return nil // 无证书 → 允许连接，应用层控制权限
		}
		// 有证书 → 必须验证通过
		pool, err := b.buildClientCAPool()
		if err != nil {
			return fmt.Errorf("build CA pool for verification: %w", err)
		}
		intermediates := x509.NewCertPool()
		// Verify the leaf once with the supplied chain. Intermediates are
		// never promoted to trust anchors, which would bypass root limits.
		var leaf *x509.Certificate
		for i, raw := range rawCerts {
			cert, err := x509.ParseCertificate(raw)
			if err != nil {
				return err
			}
			if !IsMLDSA87(cert) {
				return fmt.Errorf("peer chain requires ML-DSA-87")
			}
			if i == 0 {
				leaf = cert
			} else {
				intermediates.AddCert(cert)
			}
		}
		if leaf.IsCA {
			return fmt.Errorf("client identity must be a leaf certificate")
		}
		if b.SubCACert != nil {
			intermediates.AddCert(b.SubCACert)
		}
		chains, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		if err != nil {
			return fmt.Errorf("client certificate verification failed: %w", err)
		}
		for _, cert := range chains[0] {
			if !IsMLDSA87(cert) {
				return fmt.Errorf("verified chain requires ML-DSA-87")
			}
		}

		return nil
	}

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		// 动态证书选择：每次握手从磁盘读取最新 TLS 证书，续期后无需重启
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello != nil && hello.ServerName != "" {
				logger.Debugf("TLS SNI request: %s", hello.ServerName)
			}
			return getServerCert()
		},
		ClientAuth: tls.RequestClientCert,
		ClientCAs:  clientCAPool,
		// CNSA 2.0: ML-DSA 签名只在 TLS 1.3 中可用。
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"tunnel/1", "edge-health/1"},
		// GetConfigForClient: 每次握手动态重建 ClientCAs，SubCA 轮换后自动生效
		// 注意：返回的 config 会完全替代 base config，必须包含所有必要字段
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			pool, poolErr := b.buildClientCAPool()
			if poolErr != nil {
				logger.Warnf("reload client CA pool failed: %v", poolErr)
				return nil, poolErr
			}
			return &tls.Config{
				GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
					return getServerCert()
				},
				ClientAuth:            tls.RequestClientCert,
				ClientCAs:             pool,
				MinVersion:            tls.VersionTLS13,
				NextProtos:            []string{"tunnel/1", "edge-health/1"},
				VerifyPeerCertificate: verifyPeerCert,
			}, nil
		},
		VerifyPeerCertificate: verifyPeerCert,
	}, nil
}

// buildClientCAPool pins the root; peer intermediates must chain to it.
func (b *CertificateBundle) buildClientCAPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if appendMLDSA87PEM(pool, b.RootCACertPEM) == 0 {
		return nil, fmt.Errorf("root CA requires ML-DSA-87; re-enrollment needed")
	}

	return pool, nil
}

func (b *CertificateBundle) LoadCurrentTLSCertificate() (tls.Certificate, error) {
	if b == nil {
		return tls.Certificate{}, fmt.Errorf("certificate bundle is nil")
	}

	certPEM, keyPEM, subPEM := b.TLSCertPEM, b.TLSKeyPEM, b.SubCACertPEM
	if b.TLSCertPath != "" {
		files, err := readCertificateMaterial(filepath.Dir(b.TLSCertPath))
		if err != nil {
			return tls.Certificate{}, err
		}
		certPEM, keyPEM, subPEM = files["edge-tls.crt"], files["edge-tls.key"], files["edge-sub-ca.crt"]
	}
	return buildTLSKeyPair(certPEM, keyPEM, subPEM)
}

// Create

func (b *CertificateBundle) CreateClientTLSCertificate() (tls.Certificate, error) {
	cert, err := buildTLSKeyPair(b.TLSCertPEM, b.TLSKeyPEM, b.SubCACertPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load X509 key pair: %w", err)
	}

	// Add
	// Verify

	return cert, nil
}

// Get
func (b *CertificateBundle) GetRootCAPool() (*x509.CertPool, error) {
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(b.RootCACertPEM) {
		return nil, fmt.Errorf("failed to append root CA certificate")
	}
	return caPool, nil
}

// Get
func (b *CertificateBundle) GetSubCAPool() (*x509.CertPool, error) {
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(b.SubCACertPEM) {
		return nil, fmt.Errorf("failed to append sub CA certificate")
	}
	return caPool, nil
}

// Get
func (b *CertificateBundle) GetExpiresAt() time.Time {
	if b.TLSCert == nil {
		return time.Time{}
	}
	return b.TLSCert.NotAfter
}

// Get
func (b *CertificateBundle) GetExpiresIn() time.Duration {
	return time.Until(b.GetExpiresAt())
}

// Check
func (b *CertificateBundle) WillExpireSoon(threshold time.Duration) bool {
	expiresIn := b.GetExpiresIn()
	return expiresIn < threshold && expiresIn > 0
}

// Get
func (b *CertificateBundle) GetEdgeCA() (*EdgeCA, error) {
	if b.edgeCA != nil {
		return b.edgeCA, nil
	}

	if len(b.SubCAKeyPEM) == 0 {
		return nil, fmt.Errorf("sub-CA private key not available, use CSR forwarding mode")
	}

	ca, err := NewEdgeCA(b.SubCAKeyPEM, b.SubCACertPEM, b.RootCACertPEM)
	if err != nil {
		return nil, err
	}

	b.edgeCA = ca
	return ca, nil
}

// Check
func (b *CertificateBundle) HasEdgeCA() bool {
	return len(b.SubCAKeyPEM) > 0
}

func (b *CertificateBundle) SameTLSMaterial(other *CertificateBundle) bool {
	if b == nil || other == nil {
		return false
	}
	if len(b.TLSCertPEM) > 0 || len(other.TLSCertPEM) > 0 {
		return bytes.Equal(b.TLSCertPEM, other.TLSCertPEM) && bytes.Equal(b.TLSKeyPEM, other.TLSKeyPEM)
	}
	if b.TLSCert == nil || other.TLSCert == nil {
		return false
	}
	return b.TLSCert.SerialNumber.Cmp(other.TLSCert.SerialNumber) == 0 &&
		b.TLSCert.NotAfter.Equal(other.TLSCert.NotAfter)
}

func buildTLSKeyPair(certPEM, keyPEM, subCACertPEM []byte) (tls.Certificate, error) {
	fullChainPEM := certPEM
	if len(subCACertPEM) > 0 && !bytes.Contains(certPEM, subCACertPEM) {
		fullChainPEM = append(append([]byte{}, certPEM...), subCACertPEM...)
	}
	return tls.X509KeyPair(fullChainPEM, keyPEM)
}
