package domain

// RunnerBuildInput describes source data authorized for a specific unstarted
// build reservation. It is not an execution grant or a build result.
// The checkout output and source snapshot identify server-held immutable input;
// LeaseID/RunnerID and generation identify the current consumer reservation.
type RunnerBuildInput struct {
	LeaseID            string               `json:"lease_id"`
	ProjectID          string               `json:"project_id"`
	PoolID             string               `json:"pool_id"`
	RunnerID           string               `json:"runner_id"`
	RunID              string               `json:"run_id"`
	JobID              string               `json:"job_id"`
	StepID             string               `json:"step_id"`
	Attempt            int                  `json:"attempt"`
	Generation         int64                `json:"generation"`
	InputHash          string               `json:"input_hash"`
	RunInputHash       string               `json:"run_input_hash"`
	DefinitionHash     string               `json:"definition_hash"`
	PipelineVersionID  string               `json:"pipeline_version_id"`
	RepositoryID       string               `json:"repository_id"`
	CommitSHA          string               `json:"commit_sha"`
	CheckoutOutputID   string               `json:"checkout_output_id"`
	SourceSnapshotID   string               `json:"source_snapshot_id"`
	SourceSHA256       string               `json:"source_sha256"`
	SourceSizeBytes    int64                `json:"source_size_bytes"`
	SourceFileCount    int                  `json:"source_file_count"`
	SourceFormat       string               `json:"source_format"`
	SourceSnapshot     RunnerSourceSnapshot `json:"source_snapshot"`
	CheckoutOutput     RunnerCheckoutOutput `json:"checkout_output"`
	Step               PipelineStepSpec     `json:"step"`
	ExecutionPermitted bool                 `json:"execution_permitted"`
}
