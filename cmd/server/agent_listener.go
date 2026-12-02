package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"saillet/internal/transport"
	"syscall"
	"time"

	"gorm.io/gorm"
)

// The Node Agent listener is opt-in and never trusts forwarding headers for mTLS.
// Its server certificate is separate from the dedicated Agent client CA.
func configuredAgentServer(db *gorm.DB, dataDir string) (*http.Server, error) {
	address := os.Getenv("SAILLET_AGENT_ADDR")
	certificatePath, keyPath := os.Getenv("SAILLET_AGENT_TLS_CERT"), os.Getenv("SAILLET_AGENT_TLS_KEY")
	if address == "" {
		if certificatePath != "" || keyPath != "" {
			return nil, fmt.Errorf("Agent TLS paths require SAILLET_AGENT_ADDR")
		}
		return nil, nil
	}
	authority, err := transport.LoadAgentAuthority(dataDir)
	if err != nil || authority == nil {
		return nil, fmt.Errorf("Agent identity listener requires an explicitly initialized Agent CA")
	}
	if certificatePath == "" || keyPath == "" {
		return nil, fmt.Errorf("Agent identity listener requires SAILLET_AGENT_TLS_CERT and SAILLET_AGENT_TLS_KEY")
	}
	for _, path := range []string{certificatePath, keyPath} {
		info, statErr := os.Lstat(path)
		if statErr != nil || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("Agent TLS files must be existing regular files, without symlinks")
		}
		if path == keyPath {
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || int(stat.Uid) != os.Getuid() || info.Mode().Perm() != 0600 {
				return nil, fmt.Errorf("Agent TLS private key must be owned by the service user with mode 0600")
			}
		}
	}
	certificate, err := tls.LoadX509KeyPair(certificatePath, keyPath)
	if err != nil || len(certificate.Certificate) == 0 {
		return nil, fmt.Errorf("Agent TLS certificate and key are invalid")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("Agent TLS certificate is invalid")
	}
	serverAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			serverAuth = true
		}
	}
	now := time.Now()
	if !serverAuth || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || len(leaf.DNSNames)+len(leaf.IPAddresses) == 0 {
		return nil, fmt.Errorf("Agent TLS requires an unexpired serverAuth certificate with a DNS or IP SAN")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(authority.CAPEM()) {
		return nil, fmt.Errorf("Agent client CA is invalid")
	}
	return &http.Server{
		Addr:              address,
		Handler:           transport.NewAgentHandler(db, authority),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, ClientCAs: roots, ClientAuth: tls.VerifyClientCertIfGiven},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}, nil
}
