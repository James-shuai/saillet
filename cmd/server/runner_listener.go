package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"saillet/internal/application"
	"saillet/internal/transport"
	"syscall"
	"time"

	"gorm.io/gorm"
)

// The identity listener is opt-in and never trusts forwarding headers for mTLS.
// Its server certificate is separate from the dedicated Runner client CA.
func configuredRunnerServer(db *gorm.DB, dataDir string) (*http.Server, error) {
	leaseFlag := os.Getenv("SAILLET_RUNNER_LEASES_ENABLED")
	if leaseFlag != "" && leaseFlag != "0" && leaseFlag != "1" {
		return nil, fmt.Errorf("SAILLET_RUNNER_LEASES_ENABLED must be 0 or 1")
	}
	sourceFlag := os.Getenv("SAILLET_RUNNER_SOURCES_ENABLED")
	if sourceFlag != "" && sourceFlag != "0" && sourceFlag != "1" {
		return nil, fmt.Errorf("SAILLET_RUNNER_SOURCES_ENABLED must be 0 or 1")
	}
	if sourceFlag == "1" && leaseFlag != "1" {
		return nil, fmt.Errorf("Runner source snapshots require reservation leases to be enabled")
	}
	checkoutFlag := os.Getenv("SAILLET_RUNNER_CHECKOUT_ENABLED")
	if checkoutFlag != "" && checkoutFlag != "0" && checkoutFlag != "1" {
		return nil, fmt.Errorf("SAILLET_RUNNER_CHECKOUT_ENABLED must be 0 or 1")
	}
	if checkoutFlag == "1" && sourceFlag != "1" {
		return nil, fmt.Errorf("Runner checkout completion requires source snapshots to be enabled")
	}
	buildInputFlag := os.Getenv("SAILLET_RUNNER_BUILD_INPUTS_ENABLED")
	if buildInputFlag != "" && buildInputFlag != "0" && buildInputFlag != "1" {
		return nil, fmt.Errorf("SAILLET_RUNNER_BUILD_INPUTS_ENABLED must be 0 or 1")
	}
	if buildInputFlag == "1" && checkoutFlag != "1" {
		return nil, fmt.Errorf("Runner build input handoff requires checkout confirmation")
	}
	execFactsFlag := os.Getenv("SAILLET_RUNNER_EXECUTION_FACTS_ENABLED")
	if execFactsFlag != "" && execFactsFlag != "0" && execFactsFlag != "1" {
		return nil, fmt.Errorf("SAILLET_RUNNER_EXECUTION_FACTS_ENABLED must be 0 or 1")
	}
	if execFactsFlag == "1" && buildInputFlag != "1" {
		return nil, fmt.Errorf("Runner execution facts require build input handoff to be enabled")
	}
	address := os.Getenv("SAILLET_RUNNER_ADDR")
	certificatePath, keyPath := os.Getenv("SAILLET_RUNNER_TLS_CERT"), os.Getenv("SAILLET_RUNNER_TLS_KEY")
	if address == "" {
		if leaseFlag == "1" {
			return nil, fmt.Errorf("Runner reservation leases require the dedicated TLS listener")
		}
		if certificatePath != "" || keyPath != "" {
			return nil, fmt.Errorf("Runner TLS paths require SAILLET_RUNNER_ADDR")
		}
		return nil, nil
	}
	authority, err := transport.LoadRunnerAuthority(dataDir)
	if err != nil || authority == nil {
		return nil, fmt.Errorf("Runner identity listener requires an explicitly initialized Runner CA")
	}
	if certificatePath == "" || keyPath == "" {
		return nil, fmt.Errorf("Runner identity listener requires SAILLET_RUNNER_TLS_CERT and SAILLET_RUNNER_TLS_KEY")
	}
	for _, path := range []string{certificatePath, keyPath} {
		info, statErr := os.Lstat(path)
		if statErr != nil || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("Runner TLS files must be existing regular files, without symlinks")
		}
		if path == keyPath {
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || int(stat.Uid) != os.Getuid() || info.Mode().Perm() != 0600 {
				return nil, fmt.Errorf("Runner TLS private key must be owned by the service user with mode 0600")
			}
		}
	}
	certificate, err := tls.LoadX509KeyPair(certificatePath, keyPath)
	if err != nil || len(certificate.Certificate) == 0 {
		return nil, fmt.Errorf("Runner TLS certificate and key are invalid")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("Runner TLS certificate is invalid")
	}
	serverAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			serverAuth = true
		}
	}
	now := time.Now()
	if !serverAuth || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || len(leaf.DNSNames)+len(leaf.IPAddresses) == 0 {
		return nil, fmt.Errorf("Runner TLS requires an unexpired serverAuth certificate with a DNS or IP SAN")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(authority.CAPEM()) {
		return nil, fmt.Errorf("Runner client CA is invalid")
	}
	leaseKey, err := application.LoadRequestHashKey(dataDir)
	if err != nil {
		return nil, fmt.Errorf("Runner reservation signing key is unavailable")
	}
	writeTimeout := 15 * time.Second
	if sourceFlag == "1" {
		writeTimeout = 45 * time.Second
	}
	return &http.Server{
		Addr: address, Handler: transport.NewRunnerHandler(db, authority, transport.RunnerProtocolOptions{LeaseKey: leaseKey, LeasesEnabled: leaseFlag == "1", SourcesEnabled: sourceFlag == "1", CheckoutEnabled: checkoutFlag == "1", BuildInputsEnabled: buildInputFlag == "1", ExecutionFactsEnabled: execFactsFlag == "1", DataDir: dataDir}),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, ClientCAs: roots, ClientAuth: tls.VerifyClientCertIfGiven},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: writeTimeout, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
	}, nil
}
