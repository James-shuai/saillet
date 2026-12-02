// saillet-runner prepares immutable source in a dedicated local workspace.
// It does not start user code, BuildKit, or a system service.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"syscall"
	"time"

	"saillet/internal/buildinfo"
	"saillet/internal/runnerbuildinput"
	"saillet/internal/runnerbuildprepare"
	"saillet/internal/runnerclient"
	"saillet/internal/runnerexec"
	"saillet/internal/runnerpreflight"
	"saillet/internal/runnerprepare"
	"saillet/internal/runnerwork"
)

type fileConfig struct {
	ServerOrigin     string `json:"server_origin"`
	ServerCAFile     string `json:"server_ca_file"`
	ClientCertFile   string `json:"client_cert_file"`
	ClientKeyFile    string `json:"client_key_file"`
	WorkDir          string `json:"work_dir"`
	Architecture     string `json:"architecture"`
	FreeSlots        int    `json:"free_slots"`
	CompleteCheckout bool   `json:"complete_checkout,omitempty"`
}
type commandError struct{ Code string }

func (e *commandError) Error() string { return e.Code }
func invalid(code string) error       { return &commandError{Code: code} }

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
	// The configuration is a flat object. Reject duplicate keys before typed
	// decoding so a second path cannot silently replace the first declaration.
	keys := json.NewDecoder(bytes.NewReader(raw))
	first, err := keys.Token()
	if err != nil || first != json.Delim('{') {
		return nil, invalid("INVALID_CONFIG")
	}
	seen := map[string]bool{}
	allowed := map[string]bool{
		"server_origin": true, "server_ca_file": true, "client_cert_file": true,
		"client_key_file": true, "work_dir": true, "architecture": true,
		"free_slots": true, "complete_checkout": true,
	}
	for keys.More() {
		name, err := keys.Token()
		key, ok := name.(string)
		if err != nil || !ok || !allowed[key] || seen[key] {
			return nil, invalid("INVALID_CONFIG")
		}
		seen[key] = true
		var value json.RawMessage
		if keys.Decode(&value) != nil {
			return nil, invalid("INVALID_CONFIG")
		}
	}
	if _, err = keys.Token(); err != nil {
		return nil, invalid("INVALID_CONFIG")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var config fileConfig
	if dec.Decode(&config) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, invalid("INVALID_CONFIG")
	}
	if config.ServerOrigin == "" || (config.Architecture != "amd64" && config.Architecture != "arm64") || config.FreeSlots < 1 || config.FreeSlots > 8 || config.WorkDir == "" || config.ServerCAFile == "" || config.ClientCertFile == "" || config.ClientKeyFile == "" {
		return nil, invalid("INVALID_CONFIG")
	}
	for _, field := range []*string{&config.WorkDir, &config.ServerCAFile, &config.ClientCertFile, &config.ClientKeyFile} {
		if !filepath.IsAbs(*field) {
			*field = filepath.Join(filepath.Dir(path), *field)
		}
		*field, err = filepath.Abs(*field)
		if err != nil {
			return nil, invalid("INVALID_CONFIG")
		}
	}
	// The extracted source must never share its managed root with credentials or
	// the configuration used to connect to the control plane.
	for _, credential := range []string{path, config.ServerCAFile, config.ClientCertFile, config.ClientKeyFile} {
		relative, e := filepath.Rel(config.WorkDir, credential)
		if e != nil || relative == "." || (relative != ".." && !startsParent(relative)) {
			return nil, invalid("CREDENTIALS_IN_WORK_DIR")
		}
	}
	return &config, nil
}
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
func startsParent(path string) bool {
	return len(path) > 3 && path[:3] == ".."+string(filepath.Separator)
}
func flags(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	return f
}
func emit(out io.Writer, value any) error { return json.NewEncoder(out).Encode(value) }
func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		_, err := fmt.Fprintln(out, "Usage: saillet-runner check --config FILE\n       saillet-runner prepare-source --config FILE [--timeout 5m]\n       saillet-runner prepare-build-input --config FILE [--timeout 5m]\n       saillet-runner execute-build --config FILE --run-id ID --job-id ID --context-dir DIR [--dockerfile Dockerfile] [--buildkit-addr unix:///run/buildkit/buildkitd.sock] [--buildkit-container NAME] [--buildctl-bin buildctl] [--image-ref REF] [--insecure-registry] [--timeout 10m]\n       saillet-runner status --work-dir DIR\n       saillet-runner preflight --work-dir DIR --architecture ARCH")
		return err
	}
	if args[0] == "version" {
		_, err := fmt.Fprintln(out, buildinfo.Summary("saillet-runner"))
		return err
	}
	switch args[0] {
	case "check", "prepare-source", "prepare-build-input":
		f := flags(args[0])
		configName := f.String("config", "", "private JSON configuration")
		timeout := f.Duration("timeout", 5*time.Minute, "operation deadline")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 || *timeout < time.Second || *timeout > 30*time.Minute {
			return invalid("INVALID_ARGUMENTS")
		}
		config, err := loadConfig(*configName)
		if err != nil {
			return err
		}
		client, err := runnerclient.New(runnerclient.Config{Origin: config.ServerOrigin, ServerCAFile: config.ServerCAFile, ClientCertFile: config.ClientCertFile, ClientKeyFile: config.ClientKeyFile})
		if err != nil {
			return err
		}
		defer client.Close()
		ctx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		if args[0] == "check" {
			identity, err := client.Identity(ctx)
			if err != nil {
				return err
			}
			return emit(out, map[string]any{"runner_id": identity.ID, "project_id": identity.ProjectID, "pool_id": identity.PoolID, "status": identity.Status, "execution_permitted": false})
		}
		if args[0] == "prepare-build-input" && config.CompleteCheckout {
			return invalid("INVALID_CONFIG")
		}
		store, err := runnerwork.Open(config.WorkDir)
		if err != nil {
			return err
		}
		defer store.Close()
		if args[0] == "prepare-build-input" {
			result, err := runnerbuildprepare.Prepare(ctx, client, store, runnerbuildprepare.Config{Origin: config.ServerOrigin, Architecture: config.Architecture, FreeSlots: config.FreeSlots})
			if err != nil {
				return err
			}
			return emit(out, result)
		}
		result, err := runnerprepare.Prepare(ctx, client, store, runnerprepare.Config{Origin: config.ServerOrigin, Architecture: config.Architecture, FreeSlots: config.FreeSlots, CompleteCheckout: config.CompleteCheckout})
		if err != nil {
			return err
		}
		return emit(out, result)
	case "execute-build":
		f := flags("execute-build")
		configName := f.String("config", "", "private JSON configuration")
		runID := f.String("run-id", "", "pipeline run ID")
		jobID := f.String("job-id", "", "pipeline step/job ID")
		contextDir := f.String("context-dir", "", "local build context directory")
		dockerfile := f.String("dockerfile", "Dockerfile", "Dockerfile path relative to context-dir")
		buildkitAddr := f.String("buildkit-addr", "unix:///run/buildkit/buildkitd.sock", "BuildKit daemon address")
		buildkitContainer := f.String("buildkit-container", "", "optional container name for docker exec buildctl")
		containerContextDir := f.String("container-context-dir", "", "optional mounted context directory inside buildkit container")
		buildctlBin := f.String("buildctl-bin", "buildctl", "buildctl binary path")
		imageRef := f.String("image-ref", "", "optional OCI image reference to push")
		insecureRegistry := f.Bool("insecure-registry", false, "allow insecure registry push")
		trivyBin := f.String("trivy-bin", "", "optional trivy binary path for post-build scan")
		trivyContainer := f.String("trivy-container", "", "optional container name for docker exec trivy")
		timeout := f.Duration("timeout", 10*time.Minute, "operation deadline")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 || *configName == "" || *runID == "" || *jobID == "" || *contextDir == "" || *timeout < time.Second || *timeout > 30*time.Minute {
			return invalid("INVALID_ARGUMENTS")
		}
		config, err := loadConfig(*configName)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		result, err := runnerexec.ExecuteBuild(ctx, runnerexec.ExecuteBuildConfig{
			Client: runnerexec.ClientConfig{
				ServerOrigin:   config.ServerOrigin,
				ServerCAFile:   config.ServerCAFile,
				ClientCertFile: config.ClientCertFile,
				ClientKeyFile:  config.ClientKeyFile,
			},
			RunID:               *runID,
			JobID:               *jobID,
			ContextDir:          *contextDir,
			Dockerfile:          *dockerfile,
			BuildkitAddr:        *buildkitAddr,
			BuildkitContainer:   *buildkitContainer,
			ContainerContextDir: *containerContextDir,
			BuildctlBin:         *buildctlBin,
			PushImageRef:        *imageRef,
			InsecureRegistry:    *insecureRegistry,
			TrivyCommand:        *trivyBin,
			TrivyContainer:      *trivyContainer,
		})
		if err != nil {
			return err
		}
		return emit(out, result)
	case "preflight":
		f := flags("preflight")
		workDir := f.String("work-dir", "", "existing directory to inspect")
		arch := f.String("architecture", "", "requested architecture")
		minDisk := f.Uint64("min-disk-gib", 40, "minimum available disk")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 || *workDir == "" || (*arch != "amd64" && *arch != "arm64") || *minDisk < 1 || *minDisk > 1048576 {
			return invalid("INVALID_ARGUMENTS")
		}
		report := runnerpreflight.Probe(ctx, runnerpreflight.Options{WorkDir: *workDir, Architecture: *arch, MinDiskBytes: *minDisk * (1 << 30)})
		return emit(out, report)
	case "status":
		f := flags("status")
		workDir := f.String("work-dir", "", "existing managed workspace")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 || *workDir == "" {
			return invalid("INVALID_ARGUMENTS")
		}
		info, err := os.Lstat(*workDir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return invalid("WORKSPACE_UNAVAILABLE")
		}
		marker, markerError := os.Lstat(filepath.Join(*workDir, runnerwork.MarkerName))
		if markerError != nil || !marker.Mode().IsRegular() {
			return invalid("WORKSPACE_UNAVAILABLE")
		}
		store, err := runnerwork.Open(*workDir)
		if err != nil {
			return err
		}
		defer store.Close()
		journal, err := store.Load()
		if err != nil {
			return err
		}
		result := map[string]any{"phase": "empty", "execution_permitted": false, "authorization_valid": false, "source_integrity": "not_available"}
		if journal != nil {
			result["phase"] = journal.Phase
			if journal.Mode == "build_input" {
				result["mode"] = journal.Mode
			}
			result["runner_id"] = journal.RunnerID
			result["project_id"] = journal.ProjectID
			result["pool_id"] = journal.PoolID
			result["downloaded_bytes"] = journal.DownloadedBytes
			if journal.Lease != nil {
				result["lease_id"] = journal.Lease.ID
			}
			if journal.Snapshot != nil {
				result["snapshot_id"] = journal.Snapshot.ID
				result["sha256"] = journal.Snapshot.SHA256
				result["size_bytes"] = journal.Snapshot.SizeBytes
				result["file_count"] = journal.Snapshot.FileCount
			}
			if journal.Snapshot != nil && (journal.Phase == "verified" || journal.Phase == "release_pending" || journal.Phase == "released" || journal.Phase == "checkout_completed") {
				if journal.Mode == "build_input" && (journal.Lease == nil || !runnerclient.BuildInputMatchesLease(journal.BuildBinding, journal.Lease) || !reflect.DeepEqual(*journal.Snapshot, journal.BuildBinding.SourceSnapshot)) {
					return invalid("WORK_JOURNAL_INVALID")
				}
				path, err := store.VerifyMaterialized(ctx, *journal.Snapshot)
				if err != nil {
					return err
				}
				if journal.Mode == "build_input" {
					archive, err := store.OpenVerifiedArchive(ctx, *journal.Snapshot)
					if err != nil {
						return err
					}
					plan, inspectErr := runnerbuildinput.Inspect(ctx, archive, *journal.BuildBinding)
					closeErr := archive.Close()
					if inspectErr != nil {
						return inspectErr
					}
					if closeErr != nil || plan == nil || plan.ExecutionPermitted || plan.IgnoreRulesApplied {
						return invalid("WORK_SOURCE_INVALID")
					}
					result["plan"] = plan
				}
				result["source_path"] = path
				result["source_integrity"] = "verified"
			}
		}
		return emit(out, result)
	default:
		return invalid("INVALID_ARGUMENTS")
	}
}
func code(err error) string {
	var cli *commandError
	if errors.As(err, &cli) {
		return cli.Code
	}
	var protocol *runnerclient.Error
	if errors.As(err, &protocol) {
		return protocol.Code
	}
	var work *runnerwork.Error
	if errors.As(err, &work) {
		return work.Code
	}
	var prepare *runnerprepare.Error
	if errors.As(err, &prepare) {
		return prepare.Code
	}
	var buildPrepare *runnerbuildprepare.Error
	if errors.As(err, &buildPrepare) {
		return buildPrepare.Code
	}
	var inspection *runnerbuildinput.Error
	if errors.As(err, &inspection) {
		return inspection.Code
	}
	var execErr *runnerexec.Error
	if errors.As(err, &execErr) {
		return execErr.Code
	}
	if errors.Is(err, context.Canceled) {
		return "CANCELED"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "DEADLINE_EXCEEDED"
	}
	return "RUNNER_OPERATION_FAILED"
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		msg := "Runner operation did not complete; no build was executed."
		if len(os.Args) > 1 && os.Args[1] == "execute-build" {
			msg = "Runner build execution did not complete."
		}
		_ = emit(os.Stderr, map[string]any{"error": map[string]string{"code": code(err), "message": msg}})
		os.Exit(1)
	}
}
