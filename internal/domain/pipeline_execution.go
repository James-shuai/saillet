package domain

import "time"

// BuildTemplateInput defines strictly bounded parameters for rendering a
// multi-stage Dockerfile from one of the five supported build templates.
type BuildTemplateInput struct {
	Template         string            `json:"template"`
	BuildImage       string            `json:"build_image,omitempty"`
	RuntimeImage     string            `json:"runtime_image,omitempty"`
	AppDir           string            `json:"app_dir,omitempty"`
	BuildCommand     string            `json:"build_command,omitempty"`
	ArtifactPath     string            `json:"artifact_path,omitempty"`
	PackageManager   string            `json:"package_manager,omitempty"`
	DistDir          string            `json:"dist_dir,omitempty"`
	MainPackage      string            `json:"main_package,omitempty"`
	BinaryName       string            `json:"binary_name,omitempty"`
	CGOEnabled       *bool             `json:"cgo_enabled,omitempty"`
	GOARCH           string            `json:"goarch,omitempty"`
	EntrypointModule string            `json:"entrypoint_module,omitempty"`
	ServerKind       string            `json:"server_kind,omitempty"`
	Port             int               `json:"port,omitempty"`
	HealthcheckPath  string            `json:"healthcheck_path,omitempty"`
	JVMOpts          []string          `json:"jvm_opts,omitempty"`
	AppArgs          []string          `json:"app_args,omitempty"`
	BuildArgs        map[string]string `json:"build_args,omitempty"`
	RuntimeEnv       map[string]string `json:"runtime_env,omitempty"`
	JDKVersion       string            `json:"jdk_version,omitempty"`
	MavenMirror      string            `json:"maven_mirror,omitempty"`
	GradleTask       string            `json:"gradle_task,omitempty"`
	NodeVersion      string            `json:"node_version,omitempty"`
	NPMRegistry      string            `json:"npm_registry,omitempty"`
	StartCommand     string            `json:"start_command,omitempty"`
	PythonVersion    string            `json:"python_version,omitempty"`
	PipIndexURL      string            `json:"pip_index_url,omitempty"`
	GoVersion        string            `json:"go_version,omitempty"`
	GoProxy          string            `json:"go_proxy,omitempty"`
	DotnetVersion    string            `json:"dotnet_version,omitempty"`
	ProjectFile      string            `json:"project_file,omitempty"`
	RustVersion      string            `json:"rust_version,omitempty"`
	PHPVersion       string            `json:"php_version,omitempty"`
	WebRoot          string            `json:"web_root,omitempty"`
	RubyVersion      string            `json:"ruby_version,omitempty"`
}

// PipelineSpecV2 represents a schema_version=2 7-step DAG pipeline definition.
type PipelineSpecV2 struct {
	SchemaVersion int                  `json:"schema_version"`
	Steps         []PipelineStepSpecV2 `json:"steps"`
}

// PipelineStepSpecV2 defines a single step node in a v2 pipeline DAG.
type PipelineStepSpecV2 struct {
	ID                string              `json:"id"`
	Type              string              `json:"type"`
	DependsOn         []string            `json:"depends_on"`
	TimeoutSeconds    int                 `json:"timeout_seconds,omitempty"`
	Context           string              `json:"context,omitempty"`
	Dockerfile        string              `json:"dockerfile,omitempty"`
	DockerfileContent string              `json:"dockerfile_content,omitempty"`
	Template          string              `json:"template,omitempty"`
	TemplateInput     *BuildTemplateInput `json:"template_input,omitempty"`
	BuildConfig       map[string]any      `json:"build_config,omitempty"`
	EnvironmentID     string              `json:"environment_id,omitempty"`
	PlanFrom          string              `json:"plan_from,omitempty"`
	Target            string              `json:"target,omitempty"`
	ImageRef          string              `json:"image_ref,omitempty"`
	Inputs            map[string]any      `json:"inputs,omitempty"`
}

// PipelineV2Version stores an immutable published schema_version=2 pipeline definition.
type PipelineV2Version struct {
	ID            string         `json:"id" gorm:"primaryKey"`
	PipelineID    string         `json:"pipeline_id"`
	ProjectID     string         `json:"project_id"`
	RepositoryID  string         `json:"repository_id"`
	Version       int64          `json:"version"`
	SchemaVersion int            `json:"schema_version"`
	Definition    PipelineSpecV2 `json:"definition" gorm:"serializer:json;type:text"`
	InputHash     string         `json:"input_hash"`
	CreatedBy     string         `json:"created_by"`
	CreatedAt     time.Time      `json:"created_at"`
}

func (PipelineV2Version) TableName() string { return "pipeline_v2_versions" }

// PipelineV2Run represents a concrete v2 pipeline execution run pinned to an immutable version and commit.
type PipelineV2Run struct {
	ID                string     `json:"id" gorm:"primaryKey"`
	ProjectID         string     `json:"project_id"`
	PipelineID        string     `json:"pipeline_id"`
	PipelineVersionID string     `json:"pipeline_version_id"`
	Version           int64      `json:"version"`
	RepositoryID      string     `json:"repository_id"`
	SourceRef         string     `json:"source_ref"`
	CommitSHA         string     `json:"commit_sha" gorm:"column:commit_sha"`
	DefinitionHash    string     `json:"definition_hash"`
	InputHash         string     `json:"input_hash"`
	Status            RunState   `json:"status"`
	RequestedBy       string     `json:"requested_by"`
	RetryOf           string     `json:"retry_of"`
	Revision          int64      `json:"revision"`
	QueueReason       string     `json:"queue_reason"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	CanceledAt        *time.Time `json:"canceled_at"`
}

func (PipelineV2Run) TableName() string { return "pipeline_v2_runs" }

// PipelineV2Step represents an individual step instance within a v2 pipeline run.
type PipelineV2Step struct {
	ID          string    `json:"id" gorm:"primaryKey"`
	ProjectID   string    `json:"project_id"`
	RunID       string    `json:"run_id"`
	StepID      string    `json:"step_id"`
	Type        string    `json:"type"`
	Template    string    `json:"template"`
	DependsOn   []string  `json:"depends_on" gorm:"serializer:json;type:text"`
	InputsJSON  string    `json:"inputs_json" gorm:"column:inputs_json"`
	OutputsJSON string    `json:"outputs_json" gorm:"column:outputs_json"`
	Status      string    `json:"status"`
	Attempt     int       `json:"attempt"`
	Generation  int64     `json:"generation"`
	InputHash   string    `json:"input_hash"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func (PipelineV2Step) TableName() string { return "pipeline_v2_steps" }

// PipelineApproval records a production approval gate tied to a run step and plan hash.
type PipelineApproval struct {
	ID            string     `json:"id" gorm:"primaryKey"`
	ProjectID     string     `json:"project_id"`
	RunID         string     `json:"run_id"`
	StepID        string     `json:"step_id"`
	EnvironmentID string     `json:"environment_id"`
	Digest        string     `json:"digest"`
	ConfigHash    string     `json:"config_hash"`
	PlanHash      string     `json:"plan_hash"`
	RequestedBy   string     `json:"requested_by"`
	Status        string     `json:"status"`
	DecidedBy     string     `json:"decided_by"`
	Reason        string     `json:"reason"`
	Revision      int64      `json:"revision"`
	CreatedAt     time.Time  `json:"created_at"`
	DecidedAt     *time.Time `json:"decided_at"`
}

func (PipelineApproval) TableName() string { return "pipeline_approvals" }

// PipelineLogSegment stores a sequence-ordered, secret-redacted log chunk from a runner execution.
type PipelineLogSegment struct {
	ID        string    `json:"id" gorm:"primaryKey"`
	ProjectID string    `json:"project_id"`
	RunID     string    `json:"run_id"`
	JobID     string    `json:"job_id"`
	Attempt   int       `json:"attempt"`
	Sequence  int64     `json:"sequence"`
	Stream    string    `json:"stream"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"created_at"`
}

func (PipelineLogSegment) TableName() string { return "pipeline_log_segments" }

// PipelineArtifact stores metadata for a verified OCI-layout tar artifact produced by a runner execution.
type PipelineArtifact struct {
	ID             string    `json:"id" gorm:"primaryKey"`
	ProjectID      string    `json:"project_id"`
	RunID          string    `json:"run_id"`
	JobID          string    `json:"job_id"`
	Attempt        int       `json:"attempt"`
	Generation     int64     `json:"generation"`
	MediaType      string    `json:"media_type"`
	Format         string    `json:"format"`
	SHA256         string    `json:"sha256" gorm:"column:sha256"`
	SizeBytes      int64     `json:"size_bytes"`
	StorageRelPath string    `json:"storage_rel_path"`
	CreatedAt      time.Time `json:"created_at"`
}

func (PipelineArtifact) TableName() string { return "pipeline_artifacts" }

// RunnerExecution records authoritative execution facts reported by an mTLS-authenticated runner.
type RunnerExecution struct {
	ID          string     `json:"id" gorm:"primaryKey"`
	ProjectID   string     `json:"project_id"`
	RunnerID    string     `json:"runner_id"`
	LeaseID     string     `json:"lease_id"`
	RunID       string     `json:"run_id"`
	JobID       string     `json:"job_id"`
	StepID      string     `json:"step_id"`
	Attempt     int        `json:"attempt"`
	Generation  int64      `json:"generation"`
	InputHash   string     `json:"input_hash"`
	Status      string     `json:"status"`
	ExitCode    *int       `json:"exit_code"`
	Error       string     `json:"error"`
	StartedAt   time.Time  `json:"started_at"`
	HeartbeatAt time.Time  `json:"heartbeat_at"`
	EndedAt     *time.Time `json:"ended_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
}

func (RunnerExecution) TableName() string { return "runner_executions" }
