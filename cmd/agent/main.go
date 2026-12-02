// saillet-agent is the standalone Node Agent binary for Saillet clusters.
// It uses TLS 1.3 + mTLS, a flock-protected local journal, and allowlisted declarative actions.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"saillet/internal/agentclient"
	"saillet/internal/agentdocker"
	"saillet/internal/agentpki"
	"saillet/internal/buildinfo"
)

type fileConfig struct {
	ServerOrigin   string `json:"server_origin"`
	ServerCAFile   string `json:"server_ca_file"`
	ClientCertFile string `json:"client_cert_file"`
	ClientKeyFile  string `json:"client_key_file"`
	StateDir       string `json:"state_dir"`
	ClusterID      string `json:"cluster_id,omitempty"`
	NodeID         string `json:"node_id,omitempty"`
	Role           string `json:"role,omitempty"`
	Architecture   string `json:"architecture,omitempty"`
	OS             string `json:"os,omitempty"`
	DockerSocket   string `json:"docker_socket,omitempty"`
}

type commandError struct{ Code string }

func (e *commandError) Error() string { return e.Code }
func invalid(code string) error       { return &commandError{Code: code} }

func splitPath(path string) []string {
	var result []string
	for {
		dir, base := filepath.Split(path)
		if base != "" {
			result = append([]string{base}, result...)
		}
		cleaned := filepath.Clean(dir)
		if cleaned == "." || cleaned == string(filepath.Separator) || cleaned == path {
			return result
		}
		path = cleaned
	}
}

func loadConfig(name string) (*fileConfig, error) {
	path, err := filepath.Abs(name)
	if err != nil || name == "" {
		return nil, invalid("INVALID_CONFIG")
	}
	current := string(filepath.Separator)
	for _, part := range splitPath(path) {
		current = filepath.Join(current, part)
		info, e := os.Lstat(current)
		if e != nil || info.Mode()&os.ModeSymlink != 0 {
			return nil, invalid("INVALID_CONFIG")
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > 16384 {
		return nil, invalid("INVALID_CONFIG")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Getuid() {
		return nil, invalid("INVALID_CONFIG")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, invalid("INVALID_CONFIG")
	}
	defer file.Close()
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, invalid("INVALID_CONFIG")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 16385))
	if err != nil || len(raw) > 16384 {
		return nil, invalid("INVALID_CONFIG")
	}
	keys := json.NewDecoder(bytes.NewReader(raw))
	first, err := keys.Token()
	if err != nil || first != json.Delim('{') {
		return nil, invalid("INVALID_CONFIG")
	}
	seen := map[string]bool{}
	allowed := map[string]bool{
		"server_origin": true, "server_ca_file": true, "client_cert_file": true,
		"client_key_file": true, "state_dir": true, "cluster_id": true,
		"node_id": true, "role": true, "architecture": true, "os": true,
		"docker_socket": true,
	}
	for keys.More() {
		tok, err := keys.Token()
		key, ok := tok.(string)
		if err != nil || !ok || !allowed[key] || seen[key] {
			return nil, invalid("INVALID_CONFIG")
		}
		seen[key] = true
		var val json.RawMessage
		if keys.Decode(&val) != nil {
			return nil, invalid("INVALID_CONFIG")
		}
	}
	if _, err = keys.Token(); err != nil {
		return nil, invalid("INVALID_CONFIG")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg fileConfig
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, invalid("INVALID_CONFIG")
	}
	if cfg.ServerOrigin == "" || cfg.ServerCAFile == "" || cfg.ClientCertFile == "" || cfg.ClientKeyFile == "" || cfg.StateDir == "" {
		return nil, invalid("INVALID_CONFIG")
	}
	if cfg.Architecture == "" {
		cfg.Architecture = runtime.GOARCH
	}
	if cfg.OS == "" {
		cfg.OS = "linux"
	}
	for _, field := range []*string{&cfg.ServerCAFile, &cfg.ClientCertFile, &cfg.ClientKeyFile, &cfg.StateDir} {
		if !filepath.IsAbs(*field) {
			*field = filepath.Join(filepath.Dir(path), *field)
		}
		*field, err = filepath.Abs(*field)
		if err != nil {
			return nil, invalid("INVALID_CONFIG")
		}
	}
	if cfg.DockerSocket != "" {
		if strings.ContainsAny(cfg.DockerSocket, "\x00\r\n") {
			return nil, invalid("INVALID_CONFIG")
		}
		if !filepath.IsAbs(cfg.DockerSocket) {
			cfg.DockerSocket = filepath.Join(filepath.Dir(path), cfg.DockerSocket)
		}
		cfg.DockerSocket, err = filepath.Abs(cfg.DockerSocket)
		if err != nil {
			return nil, invalid("INVALID_CONFIG")
		}
	}
	return &cfg, nil
}

func flags(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	return f
}

func emit(out io.Writer, value any) error { return json.NewEncoder(out).Encode(value) }

func writePrivateFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp := path + ".tmp." + uuid.NewString()[:8]
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(tmp)
		return invalid("WRITE_FAILED")
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func loadOrCreateKey(keyPath string, createIfMissing bool) (ed25519.PrivateKey, error) {
	info, err := os.Lstat(keyPath)
	if err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0600 {
			return nil, invalid("INVALID_CLIENT_KEY")
		}
		f, err := os.OpenFile(keyPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil, invalid("INVALID_CLIENT_KEY")
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, 16385))
		if err != nil {
			return nil, invalid("INVALID_CLIENT_KEY")
		}
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "PRIVATE KEY" {
			return nil, invalid("INVALID_CLIENT_KEY")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, invalid("INVALID_CLIENT_KEY")
		}
		k, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, invalid("INVALID_CLIENT_KEY")
		}
		return k, nil
	}
	if !createIfMissing || !errors.Is(err, os.ErrNotExist) {
		return nil, invalid("INVALID_CLIENT_KEY")
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := writePrivateFileAtomic(keyPath, keyPEM); err != nil {
		return nil, err
	}
	return priv, nil
}

func buildCSR(key ed25519.PrivateKey, cn string) (string, string, error) {
	if cn == "" {
		cn = "saillet-agent"
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, key)
	if err != nil {
		return "", "", err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(pubDER)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), "sha256:" + hex.EncodeToString(sum[:]), nil
}

func readTokenFlag(token, tokenFile string) (string, error) {
	if token != "" {
		return strings.TrimSpace(token), nil
	}
	if tokenFile == "" {
		return "", invalid("TOKEN_REQUIRED")
	}
	f, err := os.OpenFile(tokenFile, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", invalid("INVALID_TOKEN_FILE")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 1024))
	if err != nil {
		return "", invalid("INVALID_TOKEN_FILE")
	}
	return strings.TrimSpace(string(raw)), nil
}

func readOptionalTextFlag(inline, filePath string, maxBytes int64) (string, error) {
	if strings.TrimSpace(inline) != "" {
		return strings.TrimSpace(inline), nil
	}
	if strings.TrimSpace(filePath) == "" {
		return "", nil
	}
	info, err := os.Lstat(filePath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > maxBytes {
		return "", invalid("INVALID_INPUT_FILE")
	}
	f, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", invalid("INVALID_INPUT_FILE")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		return "", invalid("INVALID_INPUT_FILE")
	}
	return strings.TrimSpace(string(raw)), nil
}

func collectBoundedMetrics(ctx context.Context, stateDir, dockerSocket string, seq int64) agentclient.MetricSample {
	now := time.Now().UTC()
	hm := agentdocker.CollectHostMetrics(stateDir)
	sample := agentclient.MetricSample{
		Sequence:         seq,
		SampledAt:        now,
		CPUPercent:       hm.CPUPercent,
		MemoryUsedBytes:  hm.MemoryUsedBytes,
		MemoryTotalBytes: hm.MemoryTotalBytes,
		MemoryPercent:    hm.MemoryPercent,
		DiskUsedBytes:    hm.DiskUsedBytes,
		DiskTotalBytes:   hm.DiskTotalBytes,
		DiskPercent:      hm.DiskPercent,
	}
	if dockerSocket != "" {
		if dc, err := agentdocker.NewClient(dockerSocket); err == nil {
			defer dc.Close()
			cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if count, countErr := dc.CountManagedContainers(cCtx); countErr == nil {
				sample.ContainerCount = &count
			}
		}
	}
	return sample
}

func decodeStrictCommandPayload(raw string, target any) error {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing payload data")
	}
	return nil
}

func truncateErrorMessage(msg string) string {
	trimmed := strings.TrimSpace(msg)
	if len(trimmed) > 512 {
		return trimmed[:512]
	}
	return trimmed
}

func executeAllowlistedCommand(ctx context.Context, cmd agentclient.AgentCommand, dockerSocket string) agentclient.CommandResultRecord {
	now := time.Now().UTC()
	if !agentclient.IsAllowedAction(cmd.Action) {
		return agentclient.CommandResultRecord{
			CommandID:     cmd.ID,
			Action:        cmd.Action,
			EnvironmentID: cmd.EnvironmentID,
			Generation:    cmd.Generation,
			Status:        "failed",
			ErrorMessage:  "action not allowlisted",
			CompletedAt:   now,
		}
	}

	if dockerSocket != "" && (cmd.Action == "docker_apply" || cmd.Action == "docker_stop") {
		dc, err := agentdocker.NewClient(dockerSocket)
		if err != nil {
			return agentclient.CommandResultRecord{
				CommandID:     cmd.ID,
				Action:        cmd.Action,
				EnvironmentID: cmd.EnvironmentID,
				Generation:    cmd.Generation,
				Status:        "failed",
				ErrorMessage:  truncateErrorMessage(err.Error()),
				CompletedAt:   time.Now().UTC(),
			}
		}
		defer dc.Close()

		switch cmd.Action {
		case "docker_apply":
			var payload struct {
				ResourceID    string   `json:"resource_id"`
				ImageDigest   string   `json:"image_digest"`
				CommandArgs   []string `json:"command_args,omitempty"`
				ContainerName string   `json:"container_name,omitempty"`
				HostPort      int      `json:"host_port,omitempty"`
				ContainerPort int      `json:"container_port,omitempty"`
			}
			if err := decodeStrictCommandPayload(cmd.PayloadJSON, &payload); err != nil {
				return agentclient.CommandResultRecord{
					CommandID:     cmd.ID,
					Action:        cmd.Action,
					EnvironmentID: cmd.EnvironmentID,
					Generation:    cmd.Generation,
					Status:        "failed",
					ErrorMessage:  "invalid docker_apply payload",
					CompletedAt:   time.Now().UTC(),
				}
			}
			cid, err := dc.ApplyContainer(ctx, agentdocker.ApplySpec{
				ResourceID:    payload.ResourceID,
				ImageDigest:   payload.ImageDigest,
				CommandArgs:   payload.CommandArgs,
				Generation:    cmd.Generation,
				ContainerName: payload.ContainerName,
				HostPort:      payload.HostPort,
				ContainerPort: payload.ContainerPort,
			})
			if err != nil {
				return agentclient.CommandResultRecord{
					CommandID:     cmd.ID,
					Action:        cmd.Action,
					EnvironmentID: cmd.EnvironmentID,
					Generation:    cmd.Generation,
					Status:        "failed",
					ErrorMessage:  truncateErrorMessage(err.Error()),
					CompletedAt:   time.Now().UTC(),
				}
			}
			refID := cid
			if len(refID) > 12 {
				refID = refID[:12]
			}
			return agentclient.CommandResultRecord{
				CommandID:     cmd.ID,
				Action:        cmd.Action,
				EnvironmentID: cmd.EnvironmentID,
				Generation:    cmd.Generation,
				Status:        "succeeded",
				EvidenceRef:   "docker:" + refID,
				CompletedAt:   time.Now().UTC(),
			}

		case "docker_stop":
			var payload struct {
				ResourceID string `json:"resource_id"`
			}
			if err := decodeStrictCommandPayload(cmd.PayloadJSON, &payload); err != nil {
				return agentclient.CommandResultRecord{
					CommandID:     cmd.ID,
					Action:        cmd.Action,
					EnvironmentID: cmd.EnvironmentID,
					Generation:    cmd.Generation,
					Status:        "failed",
					ErrorMessage:  "invalid docker_stop payload",
					CompletedAt:   time.Now().UTC(),
				}
			}
			if err := dc.StopContainer(ctx, payload.ResourceID); err != nil {
				return agentclient.CommandResultRecord{
					CommandID:     cmd.ID,
					Action:        cmd.Action,
					EnvironmentID: cmd.EnvironmentID,
					Generation:    cmd.Generation,
					Status:        "failed",
					ErrorMessage:  truncateErrorMessage(err.Error()),
					CompletedAt:   time.Now().UTC(),
				}
			}
			return agentclient.CommandResultRecord{
				CommandID:     cmd.ID,
				Action:        cmd.Action,
				EnvironmentID: cmd.EnvironmentID,
				Generation:    cmd.Generation,
				Status:        "succeeded",
				EvidenceRef:   "docker-stop:" + payload.ResourceID,
				CompletedAt:   time.Now().UTC(),
			}
		}
	}

	// Declarative dry-run execution hook (no arbitrary shell execution).
	return agentclient.CommandResultRecord{
		CommandID:     cmd.ID,
		Action:        cmd.Action,
		EnvironmentID: cmd.EnvironmentID,
		Generation:    cmd.Generation,
		Status:        "succeeded",
		EvidenceRef:   "agent-op:" + cmd.ID,
		CompletedAt:   now,
	}
}

func runPollOnce(ctx context.Context, cfg *fileConfig, timeout time.Duration) (map[string]any, error) {
	journal, err := agentclient.OpenJournal(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	defer journal.Close()
	client, err := agentclient.New(agentclient.Config{
		Origin:         cfg.ServerOrigin,
		ServerCAFile:   cfg.ServerCAFile,
		ClientCertFile: cfg.ClientCertFile,
		ClientKeyFile:  cfg.ClientKeyFile,
	})
	if err != nil {
		return nil, err
	}
	defer client.Close()
	opCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmds, err := client.PollCommands(opCtx)
	if err != nil {
		return nil, err
	}
	processed := 0
	rejected := 0
	for _, cmd := range cmds {
		existing, valErr := journal.ValidateAndAcceptCommand(cmd, time.Now().UTC())
		if valErr != nil {
			rejected++
			_, _ = client.ReportResult(opCtx, agentclient.ReportResultRequest{
				CommandID:    cmd.ID,
				Status:       "failed",
				ErrorMessage: valErr.Error(),
			})
			continue
		}
		var rec agentclient.CommandResultRecord
		if existing != nil {
			rec = *existing
		} else {
			rec = executeAllowlistedCommand(opCtx, cmd, cfg.DockerSocket)
			if err := journal.RecordCommandResult(cmd, rec); err != nil {
				return nil, err
			}
		}
		if _, err := client.ReportResult(opCtx, agentclient.ReportResultRequest{
			CommandID:    cmd.ID,
			Status:       rec.Status,
			EvidenceRef:  rec.EvidenceRef,
			ErrorMessage: rec.ErrorMessage,
		}); err != nil {
			return nil, err
		}
		processed++
	}
	return map[string]any{"polled": len(cmds), "processed": processed, "rejected": rejected}, nil
}

func runReportMetrics(ctx context.Context, cfg *fileConfig, timeout time.Duration) (*agentclient.MetricsAck, error) {
	journal, err := agentclient.OpenJournal(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	defer journal.Close()
	seq, err := journal.NextSequence()
	if err != nil {
		return nil, err
	}
	opCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	now := time.Now().UTC()
	sample := collectBoundedMetrics(opCtx, cfg.StateDir, cfg.DockerSocket, seq)
	if err := journal.BufferMetrics([]agentclient.MetricSample{sample}, now); err != nil {
		return nil, err
	}
	batch, err := journal.PendingMetrics(100, now)
	if err != nil {
		return nil, err
	}
	client, err := agentclient.New(agentclient.Config{
		Origin:         cfg.ServerOrigin,
		ServerCAFile:   cfg.ServerCAFile,
		ClientCertFile: cfg.ClientCertFile,
		ClientKeyFile:  cfg.ClientKeyFile,
	})
	if err != nil {
		return nil, err
	}
	defer client.Close()
	ack, err := client.ReportMetrics(opCtx, batch)
	if err != nil {
		return nil, err
	}
	if len(batch) > 0 {
		if err := journal.AckMetrics(batch[len(batch)-1].Sequence); err != nil {
			return nil, err
		}
	}
	return ack, nil
}

func errorCode(err error) string {
	var ce *commandError
	var ae *agentclient.Error
	switch {
	case errors.As(err, &ce):
		return ce.Code
	case errors.As(err, &ae):
		return ae.Code
	default:
		return "AGENT_FAILED"
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		_, err := fmt.Fprintln(out, "Usage: saillet-agent enroll --config FILE (--token TOKEN | --token-file FILE)\n       saillet-agent renew --config FILE\n       saillet-agent recover --config FILE (--token TOKEN | --token-file FILE)\n       saillet-agent fingerprint [--key /etc/saillet-agent/agent.key]\n       saillet-agent poll-once --config FILE\n       saillet-agent report-metrics --config FILE\n       saillet-agent bootstrap-report --config FILE --method METHOD [--cluster-id ID] [--api-endpoint URL] [--kubeconfig-file FILE]\n       saillet-agent fetch-join-config --config FILE [--cluster-id ID] [--field FIELD]\n       saillet-agent serve --config FILE [--interval 10s] [--timeout 25s]\n       saillet-agent status --config FILE\n       saillet-agent version")
		return err
	}
	if args[0] == "version" {
		_, err := fmt.Fprintln(out, buildinfo.Summary("saillet-agent"))
		return err
	}

	switch args[0] {
	case "enroll":
		f := flags("enroll")
		configName := f.String("config", "", "private JSON configuration")
		token := f.String("token", "", "single-use bootstrap token")
		tokenFile := f.String("token-file", "", "file containing bootstrap token")
		timeout := f.Duration("timeout", 30*time.Second, "operation deadline")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 {
			return invalid("INVALID_ARGUMENTS")
		}
		cfg, err := loadConfig(*configName)
		if err != nil {
			return err
		}
		tok, err := readTokenFlag(*token, *tokenFile)
		if err != nil {
			return err
		}
		key, err := loadOrCreateKey(cfg.ClientKeyFile, true)
		if err != nil {
			return err
		}
		csrPEM, fp, err := buildCSR(key, cfg.NodeID)
		if err != nil {
			return err
		}
		bc, err := agentclient.NewBootstrapClient(cfg.ServerOrigin, cfg.ServerCAFile)
		if err != nil {
			return err
		}
		defer bc.Close()
		opCtx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		resp, err := bc.Enroll(opCtx, agentclient.EnrollRequest{
			BootstrapToken: tok,
			CSRPEM:         csrPEM,
			ClusterID:      cfg.ClusterID,
			NodeID:         cfg.NodeID,
			Role:           cfg.Role,
			OS:             cfg.OS,
			Architecture:   cfg.Architecture,
		})
		if err != nil {
			return err
		}
		if err := writePrivateFileAtomic(cfg.ClientCertFile, []byte(resp.CertificatePEM)); err != nil {
			return err
		}
		return emit(out, map[string]any{
			"node_id":     resp.Node.ID,
			"cluster_id":  resp.Node.ClusterID,
			"status":      resp.Node.Status,
			"serial":      resp.Serial,
			"fingerprint": fp,
			"expires_at":  resp.ExpiresAt,
		})

	case "recover":
		f := flags("recover")
		configName := f.String("config", "", "private JSON configuration")
		token := f.String("token", "", "single-use recovery token")
		tokenFile := f.String("token-file", "", "file containing recovery token")
		timeout := f.Duration("timeout", 30*time.Second, "operation deadline")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 {
			return invalid("INVALID_ARGUMENTS")
		}
		cfg, err := loadConfig(*configName)
		if err != nil {
			return err
		}
		tok, err := readTokenFlag(*token, *tokenFile)
		if err != nil {
			return err
		}
		key, err := loadOrCreateKey(cfg.ClientKeyFile, false)
		if err != nil {
			return err
		}
		csrPEM, fp, err := buildCSR(key, cfg.NodeID)
		if err != nil {
			return err
		}
		bc, err := agentclient.NewBootstrapClient(cfg.ServerOrigin, cfg.ServerCAFile)
		if err != nil {
			return err
		}
		defer bc.Close()
		opCtx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		resp, err := bc.Recover(opCtx, agentclient.RecoverRequest{
			RecoveryToken: tok,
			CSRPEM:        csrPEM,
			NodeID:        cfg.NodeID,
		})
		if err != nil {
			return err
		}
		if err := writePrivateFileAtomic(cfg.ClientCertFile, []byte(resp.CertificatePEM)); err != nil {
			return err
		}
		return emit(out, map[string]any{
			"node_id":     resp.Node.ID,
			"status":      resp.Node.Status,
			"serial":      resp.Serial,
			"fingerprint": fp,
			"expires_at":  resp.ExpiresAt,
		})

	case "renew":
		f := flags("renew")
		configName := f.String("config", "", "private JSON configuration")
		timeout := f.Duration("timeout", 30*time.Second, "operation deadline")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 {
			return invalid("INVALID_ARGUMENTS")
		}
		cfg, err := loadConfig(*configName)
		if err != nil {
			return err
		}
		res, err := runRenew(ctx, cfg, *timeout)
		if err != nil {
			return err
		}
		return emit(out, res)

	case "poll-once":
		f := flags("poll-once")
		configName := f.String("config", "", "private JSON configuration")
		timeout := f.Duration("timeout", 30*time.Second, "operation deadline")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 {
			return invalid("INVALID_ARGUMENTS")
		}
		cfg, err := loadConfig(*configName)
		if err != nil {
			return err
		}
		res, err := runPollOnce(ctx, cfg, *timeout)
		if err != nil {
			return err
		}
		return emit(out, res)

	case "report-metrics":
		f := flags("report-metrics")
		configName := f.String("config", "", "private JSON configuration")
		timeout := f.Duration("timeout", 30*time.Second, "operation deadline")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 {
			return invalid("INVALID_ARGUMENTS")
		}
		cfg, err := loadConfig(*configName)
		if err != nil {
			return err
		}
		ack, err := runReportMetrics(ctx, cfg, *timeout)
		if err != nil {
			return err
		}
		return emit(out, ack)

	case "serve":
		f := flags("serve")
		configName := f.String("config", "", "private JSON configuration")
		interval := f.Duration("interval", 10*time.Second, "tick interval")
		timeout := f.Duration("timeout", 25*time.Second, "per-operation deadline")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 || *interval <= 0 || *timeout <= 0 {
			return invalid("INVALID_ARGUMENTS")
		}
		cfg, err := loadConfig(*configName)
		if err != nil {
			return err
		}
		_ = emit(out, map[string]any{
			"event":         "started",
			"timestamp":     time.Now().UTC().Format(time.RFC3339),
			"interval":      interval.String(),
			"timeout":       timeout.String(),
			"docker_socket": cfg.DockerSocket != "",
		})
		var lastRenewAttempt time.Time
		runTick := func() {
			entry := map[string]any{
				"event":     "tick",
				"timestamp": time.Now().UTC().Format(time.RFC3339),
			}
			nowUTC := time.Now().UTC()
			if due, _ := certNeedsRenewal(cfg.ClientCertFile, nowUTC, 11*time.Hour); due && (lastRenewAttempt.IsZero() || nowUTC.Sub(lastRenewAttempt) >= 5*time.Minute) {
				lastRenewAttempt = nowUTC
				if renewInfo, rErr := runRenew(ctx, cfg, *timeout); rErr != nil {
					entry["renew_error"] = errorCode(rErr)
				} else {
					entry["renewed"] = renewInfo
				}
			}
			if ack, mErr := runReportMetrics(ctx, cfg, *timeout); mErr != nil {
				entry["metrics_error"] = errorCode(mErr)
			} else if ack != nil {
				entry["metrics"] = map[string]any{
					"node_id":    ack.NodeID,
					"accepted":   ack.Accepted,
					"duplicates": ack.Duplicates,
				}
			}
			if pollRes, pErr := runPollOnce(ctx, cfg, *timeout); pErr != nil {
				entry["poll_error"] = errorCode(pErr)
			} else {
				entry["poll"] = pollRes
			}
			_ = emit(out, entry)
		}
		runTick()
		ticker := time.NewTicker(*interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = emit(out, map[string]any{
					"event":     "shutdown",
					"timestamp": time.Now().UTC().Format(time.RFC3339),
				})
				return nil
			case <-ticker.C:
				runTick()
			}
		}

	case "fingerprint":
		f := flags("fingerprint")
		keyName := f.String("key", "/etc/saillet-agent/agent.key", "private Ed25519 key file (generated if absent)")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 {
			return invalid("INVALID_ARGUMENTS")
		}
		keyPath, absErr := filepath.Abs(strings.TrimSpace(*keyName))
		if absErr != nil || strings.TrimSpace(*keyName) == "" {
			return invalid("INVALID_ARGUMENTS")
		}
		key, err := loadOrCreateKey(keyPath, true)
		if err != nil {
			return err
		}
		_, fp, err := buildCSR(key, "saillet-agent")
		if err != nil {
			return err
		}
		return emit(out, map[string]any{
			"key_file":    keyPath,
			"fingerprint": fp,
		})

	case "status":
		f := flags("status")
		configName := f.String("config", "", "private JSON configuration")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 {
			return invalid("INVALID_ARGUMENTS")
		}
		cfg, err := loadConfig(*configName)
		if err != nil {
			return err
		}
		journal, err := agentclient.OpenJournal(cfg.StateDir)
		if err != nil {
			return err
		}
		defer journal.Close()
		snap := journal.Snapshot()
		nodeID := cfg.NodeID
		var certExpiresAt *time.Time
		if certBytes, readErr := os.ReadFile(cfg.ClientCertFile); readErr == nil {
			if block, _ := pem.Decode(certBytes); block != nil {
				if leaf, parseErr := x509.ParseCertificate(block.Bytes); parseErr == nil {
					if id, idErr := agentpki.Identity(leaf); idErr == nil {
						nodeID = id
						t := leaf.NotAfter
						certExpiresAt = &t
					}
				}
			}
		}
		return emit(out, map[string]any{
			"node_id":               nodeID,
			"cert_expires_at":       certExpiresAt,
			"last_sequence":         snap.LastSequence,
			"buffered_metrics":      len(snap.MetricBuffer),
			"max_generation_by_env": snap.MaxGenerationByEnv,
		})

	case "bootstrap-report":
		f := flags("bootstrap-report")
		configName := f.String("config", "", "private JSON configuration")
		clusterID := f.String("cluster-id", "", "target cluster UUID (defaults to config cluster_id)")
		method := f.String("method", "", "bootstrap method (k3s_native|k3s_docker|kubeadm)")
		apiEndpoint := f.String("api-endpoint", "", "Kubernetes API endpoint URL")
		kubeconfigInline := f.String("kubeconfig", "", "inline kubeconfig content")
		kubeconfigFile := f.String("kubeconfig-file", "", "path to kubeconfig file")
		joinTokenInline := f.String("join-token", "", "inline join token")
		joinTokenFile := f.String("join-token-file", "", "path to join token file")
		caCertHash := f.String("ca-cert-hash", "", "discovery CA cert hash")
		joinCmdInline := f.String("join-command", "", "inline kubeadm join command")
		joinCmdFile := f.String("join-command-file", "", "path to file containing join command")
		k8sVersion := f.String("k8s-version", "", "detected Kubernetes version")
		cni := f.String("cni", "", "detected CNI plugin")
		timeout := f.Duration("timeout", 30*time.Second, "operation deadline")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 {
			return invalid("INVALID_ARGUMENTS")
		}
		cfg, err := loadConfig(*configName)
		if err != nil {
			return err
		}
		targetCluster := strings.TrimSpace(*clusterID)
		if targetCluster == "" {
			targetCluster = strings.TrimSpace(cfg.ClusterID)
		}
		if targetCluster == "" {
			return invalid("INVALID_ARGUMENTS")
		}
		kubeconfig, err := readOptionalTextFlag(*kubeconfigInline, *kubeconfigFile, 128*1024)
		if err != nil {
			return err
		}
		joinToken, err := readOptionalTextFlag(*joinTokenInline, *joinTokenFile, 4096)
		if err != nil {
			return err
		}
		joinCmd, err := readOptionalTextFlag(*joinCmdInline, *joinCmdFile, 4096)
		if err != nil {
			return err
		}
		client, err := agentclient.New(agentclient.Config{
			Origin:         cfg.ServerOrigin,
			ServerCAFile:   cfg.ServerCAFile,
			ClientCertFile: cfg.ClientCertFile,
			ClientKeyFile:  cfg.ClientKeyFile,
		})
		if err != nil {
			return err
		}
		defer client.Close()
		opCtx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		resp, err := client.ReportBootstrap(opCtx, targetCluster, agentclient.BootstrapReportRequest{
			APIEndpoint:     strings.TrimSpace(*apiEndpoint),
			Kubeconfig:      kubeconfig,
			BootstrapMethod: strings.TrimSpace(*method),
			JoinToken:       joinToken,
			CACertHash:      strings.TrimSpace(*caCertHash),
			JoinCommand:     joinCmd,
			K8sVersion:      strings.TrimSpace(*k8sVersion),
			CNI:             strings.TrimSpace(*cni),
		})
		if err != nil {
			return err
		}
		return emit(out, resp)

	case "fetch-join-config":
		f := flags("fetch-join-config")
		configName := f.String("config", "", "private JSON configuration")
		clusterID := f.String("cluster-id", "", "target cluster UUID (defaults to config cluster_id)")
		field := f.String("field", "", "optional single field to output")
		timeout := f.Duration("timeout", 30*time.Second, "operation deadline")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 {
			return invalid("INVALID_ARGUMENTS")
		}
		cfg, err := loadConfig(*configName)
		if err != nil {
			return err
		}
		targetCluster := strings.TrimSpace(*clusterID)
		if targetCluster == "" {
			targetCluster = strings.TrimSpace(cfg.ClusterID)
		}
		if targetCluster == "" {
			return invalid("INVALID_ARGUMENTS")
		}
		client, err := agentclient.New(agentclient.Config{
			Origin:         cfg.ServerOrigin,
			ServerCAFile:   cfg.ServerCAFile,
			ClientCertFile: cfg.ClientCertFile,
			ClientKeyFile:  cfg.ClientKeyFile,
		})
		if err != nil {
			return err
		}
		defer client.Close()
		opCtx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		resp, err := client.FetchJoinConfig(opCtx, targetCluster)
		if err != nil {
			return err
		}
		if *field == "" {
			return emit(out, resp)
		}
		var value string
		switch strings.TrimSpace(*field) {
		case "cluster_id":
			value = resp.ClusterID
		case "distribution":
			value = resp.Distribution
		case "bootstrap_method":
			value = resp.BootstrapMethod
		case "api_endpoint":
			value = resp.APIEndpoint
		case "master_url":
			value = resp.MasterURL
		case "join_token":
			value = resp.JoinToken
		case "ca_cert_hash":
			value = resp.CACertHash
		case "join_command":
			value = resp.JoinCommand
		default:
			return invalid("INVALID_ARGUMENTS")
		}
		if strings.ContainsAny(value, "\r\n\x00") {
			return invalid("INVALID_RESPONSE")
		}
		if strings.TrimSpace(value) == "" {
			return invalid("JOIN_FIELD_EMPTY")
		}
		_, err = fmt.Fprintln(out, value)
		return err

	default:
		return invalid("UNKNOWN_COMMAND")
	}
}

func certNeedsRenewal(certPath string, now time.Time, threshold time.Duration) (bool, time.Time) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return false, time.Time{}
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return false, time.Time{}
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, time.Time{}
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return false, leaf.NotAfter
	}
	return leaf.NotAfter.Sub(now) <= threshold, leaf.NotAfter
}

func runRenew(ctx context.Context, cfg *fileConfig, timeout time.Duration) (map[string]any, error) {
	key, err := loadOrCreateKey(cfg.ClientKeyFile, false)
	if err != nil {
		return nil, err
	}
	client, err := agentclient.New(agentclient.Config{
		Origin:         cfg.ServerOrigin,
		ServerCAFile:   cfg.ServerCAFile,
		ClientCertFile: cfg.ClientCertFile,
		ClientKeyFile:  cfg.ClientKeyFile,
	})
	if err != nil {
		return nil, err
	}
	defer client.Close()
	csrPEM, _, err := buildCSR(key, client.NodeID())
	if err != nil {
		return nil, err
	}
	opID := uuid.NewString()
	opCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := client.Renew(opCtx, agentclient.RenewRequest{
		CSRPEM:      csrPEM,
		OperationID: opID,
	})
	if err != nil {
		return nil, err
	}
	pendingCertPath := cfg.ClientCertFile + ".pending"
	if err := writePrivateFileAtomic(pendingCertPath, []byte(resp.CertificatePEM)); err != nil {
		return nil, err
	}
	confirmClient, err := agentclient.New(agentclient.Config{
		Origin:         cfg.ServerOrigin,
		ServerCAFile:   cfg.ServerCAFile,
		ClientCertFile: pendingCertPath,
		ClientKeyFile:  cfg.ClientKeyFile,
	})
	if err != nil {
		_ = os.Remove(pendingCertPath)
		return nil, err
	}
	defer confirmClient.Close()
	node, err := confirmClient.Confirm(opCtx, opID)
	if err != nil {
		_ = os.Remove(pendingCertPath)
		return nil, err
	}
	if err := os.Rename(pendingCertPath, cfg.ClientCertFile); err != nil {
		return nil, err
	}
	return map[string]any{
		"node_id":    node.ID,
		"serial":     resp.Serial,
		"expires_at": resp.ExpiresAt,
		"confirmed":  true,
	}, nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		_ = json.NewEncoder(os.Stderr).Encode(map[string]string{"error": errorCode(err)})
		os.Exit(1)
	}
}
