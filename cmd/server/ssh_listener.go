package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"saillet/internal/application"

	"gorm.io/gorm"
)

func configuredGitSSHServer(db *gorm.DB, dataDir string) (*application.GitSSHServer, net.Listener, error) {
	addr := os.Getenv("SAILLET_GIT_SSH_ADDR")
	if addr == "" {
		return nil, nil, nil
	}
	hostKeyPath := os.Getenv("SAILLET_GIT_SSH_HOST_KEY")
	if hostKeyPath == "" {
		hostKeyPath = filepath.Join(dataDir, "keys", "ssh_host_ed25519.pem")
	}
	absKeyPath, err := filepath.Abs(hostKeyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid Git SSH host key path")
	}
	signer, err := application.LoadSSHHostKey(absKeyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("Git SSH host key unavailable: %w", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("Git SSH listen failed: %w", err)
	}
	return application.NewGitSSHServer(db, dataDir, signer, nil), ln, nil
}
