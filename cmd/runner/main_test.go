package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func configFixture(t *testing.T) (string, map[string]any) {
	t.Helper()
	dir := t.TempDir()
	config := map[string]any{"server_origin": "https://runner.example.invalid:9443", "server_ca_file": "tls/ca.pem", "client_cert_file": "tls/runner.pem", "client_key_file": "tls/runner.key", "work_dir": "work", "architecture": "arm64", "free_slots": 1}
	return filepath.Join(dir, "runner.json"), config
}
func writeConfig(t *testing.T, path string, c map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(c)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
func TestConfigIsPrivateStrictAndResolvesRelativePaths(t *testing.T) {
	path, c := configFixture(t)
	writeConfig(t, path, c)
	cfg, err := loadConfig(path)
	if err != nil || cfg.WorkDir != filepath.Join(filepath.Dir(path), "work") {
		t.Fatal("relative config", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("public config allowed")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	c["task_ticket"] = "must-not-be-accepted"
	writeConfig(t, path, c)
	if _, err := loadConfig(path); err == nil {
		t.Fatal("unknown credential accepted")
	}
}
func TestConfigCannotPlaceCredentialsInsideWorkspace(t *testing.T) {
	path, c := configFixture(t)
	c["work_dir"] = "."
	writeConfig(t, path, c)
	if _, err := loadConfig(path); err == nil {
		t.Fatal("config inside managed workspace")
	}
	c["work_dir"] = "work"
	c["client_key_file"] = "work/key.pem"
	writeConfig(t, path, c)
	if _, err := loadConfig(path); err == nil {
		t.Fatal("private key in source workspace")
	}
	c["client_key_file"] = "work-neighbor/key.pem"
	writeConfig(t, path, c)
	if _, err := loadConfig(path); err != nil {
		t.Fatal("sibling incorrectly refused", err)
	}
}
func TestConfigSymlinkAndStatusMissingDoNotInitialize(t *testing.T) {
	path, c := configFixture(t)
	writeConfig(t, path, c)
	link := filepath.Join(filepath.Dir(path), "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(link); err == nil {
		t.Fatal("config symlink allowed")
	}
	missing := filepath.Join(filepath.Dir(path), "missing")
	if err := run(context.Background(), []string{"status", "--work-dir", missing}, new(bytes.Buffer)); err == nil {
		t.Fatal("missing workspace status allowed")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("status created workspace")
	}
}

func TestConfigDuplicateKeysRejected(t *testing.T) {
	path, c := configFixture(t)
	raw, _ := json.Marshal(c)
	raw = append(raw[:len(raw)-1], []byte(",\"free_slots\":2}")...)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("duplicate configuration silently accepted")
	}
	raw, _ = json.Marshal(c)
	raw = append(raw[:len(raw)-1], []byte(",\"FREE_SLOTS\":2}")...)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("case alias silently replaced configuration")
	}
}

func TestPreflightIsReadOnlyAndNeverGrantsExecution(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if err := run(context.Background(), []string{"preflight", "--work-dir", dir, "--architecture", runtime.GOARCH}, &out); err != nil {
		t.Fatal(err)
	}
	var report struct {
		ExecutionPermitted bool `json:"execution_permitted"`
		IsolationVerified  bool `json:"isolation_verified"`
		Checks             []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.ExecutionPermitted || report.IsolationVerified || len(report.Checks) == 0 {
		t.Fatal("preflight overclaimed execution or omitted checks")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("preflight changed the inspected directory", err)
	}
}
func TestCheckoutCompletionIsOptIn(t *testing.T) {
	path, config := configFixture(t)
	writeConfig(t, path, config)
	parsed, err := loadConfig(path)
	if err != nil || parsed.CompleteCheckout {
		t.Fatal("checkout should default off", err)
	}
	config["complete_checkout"] = true
	writeConfig(t, path, config)
	parsed, err = loadConfig(path)
	if err != nil || !parsed.CompleteCheckout {
		t.Fatal("checkout opt-in not loaded", err)
	}
}
