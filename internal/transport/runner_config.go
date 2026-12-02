package transport

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"saillet/internal/runnerpki"
)

// LoadRunnerAuthority never creates identity keys during normal startup.
// An explicitly configured or existing but damaged CA fails closed.
func LoadRunnerAuthority(dataDir string) (*runnerpki.Authority, error) {
	directory := os.Getenv("SAILLET_RUNNER_CA_DIR")
	explicit := directory != ""
	if !explicit {
		directory = filepath.Join(dataDir, "keys", "runner-ca")
	}
	if _, err := os.Lstat(directory); err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return nil, nil
		}
		return nil, fmt.Errorf("runner CA is unavailable; check SAILLET_RUNNER_CA_DIR")
	}
	authority, err := runnerpki.Load(directory)
	if err != nil {
		return nil, fmt.Errorf("runner CA is unavailable or invalid; check SAILLET_RUNNER_CA_DIR")
	}
	return authority, nil
}
