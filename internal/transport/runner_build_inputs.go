package transport

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/sourcesnapshot"
)

// The new build-input protocol reserves and hands off immutable data only.
// It never grants execution permission or starts a build.
func (a *API) buildInputPeer(c *gin.Context) (*x509.Certificate, bool) {
	if !a.RunnerBuildInputsEnabled || !a.RunnerCheckoutEnabled || !a.RunnerSourcesEnabled || !a.RunnerLeasesEnabled || len(a.RunnerLeaseKey) != 32 || a.DataDir == "" {
		a.fail(c, http.StatusServiceUnavailable, "RUNNER_BUILD_INPUTS_DISABLED", "Runner 构建输入交接未启用")
		return nil, false
	}
	if _, present := c.Request.Header["Range"]; present {
		a.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "请勿使用 Range 请求头")
		return nil, false
	}
	return a.sourceProtocolPeer(c)
}

// Each envelope is a flat JSON object. Reject duplicate and unknown fields,
// which could otherwise give credential and range values two interpretations.
func (a *API) bindBuildInput(c *gin.Context, target any) bool {
	invalid := func() bool {
		a.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "请求格式无效或包含重复、未知字段")
		return false
	}
	switch target.(type) {
	case *application.RunnerClaimInput, *application.RunnerLeaseProof, *runnerSourceChunkInput:
	default:
		return invalid()
	}
	raw, err := io.ReadAll(c.Request.Body)
	if err != nil || len(raw) == 0 || len(raw) > 65536 {
		return invalid()
	}
	keys := json.NewDecoder(bytes.NewReader(raw))
	opening, err := keys.Token()
	if err != nil || opening != json.Delim('{') {
		return invalid()
	}
	seen := make(map[string]bool)
	for keys.More() {
		token, err := keys.Token()
		name, ok := token.(string)
		// encoding/json matches struct fields case-insensitively, including
		// Unicode case folds. Only the exact protocol spelling is accepted.
		if err != nil || !ok || !buildInputFieldAllowed(target, name) || seen[name] {
			return invalid()
		}
		seen[name] = true
		var value json.RawMessage
		if keys.Decode(&value) != nil {
			return invalid()
		}
	}
	closing, err := keys.Token()
	if err != nil || closing != json.Delim('}') {
		return invalid()
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(target) != nil || dec.Decode(new(any)) != io.EOF {
		return invalid()
	}
	return true
}

// Keep the wire schema explicit for each flat request type. In particular,
// DisallowUnknownFields alone also accepts case-insensitive field aliases.
func buildInputFieldAllowed(target any, name string) bool {
	switch target.(type) {
	case *application.RunnerClaimInput:
		switch name {
		case "operation_id", "architecture", "free_slots":
			return true
		}
	case *application.RunnerLeaseProof, *runnerSourceChunkInput:
		switch name {
		case "operation_id", "lease_id", "attempt", "generation", "input_hash", "task_ticket":
			return true
		}
		if _, chunk := target.(*runnerSourceChunkInput); chunk {
			return name == "offset" || name == "length"
		}
	}
	return false
}

func (a *API) claimRunnerBuildInput(c *gin.Context) {
	cert, ok := a.buildInputPeer(c)
	if !ok {
		return
	}
	var input application.RunnerClaimInput
	if !a.bindBuildInput(c, &input) {
		return
	}
	var result *application.RunnerLeaseResult
	err := a.DB.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		var err error
		result, err = application.ClaimRunnerBuildInput(tx, a.RunnerLeaseKey, cert, input)
		return err
	})
	if err != nil {
		a.runnerError(c, err)
		return
	}
	a.ok(c, http.StatusOK, result)
}
func (a *API) runnerBuildInputSource(c *gin.Context) {
	cert, ok := a.buildInputPeer(c)
	if !ok {
		return
	}
	var proof application.RunnerLeaseProof
	if !a.bindBuildInput(c, &proof) {
		return
	}
	var input *domain.RunnerBuildInput
	err := a.DB.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		var err error
		input, err = application.AuthorizeRunnerBuildInput(tx, a.RunnerLeaseKey, cert, proof)
		return err
	})
	if err != nil {
		a.runnerError(c, err)
		return
	}
	a.ok(c, http.StatusOK, gin.H{"input": input, "execution_permitted": false})
}
func (a *API) runnerBuildInputContent(c *gin.Context) {
	cert, ok := a.buildInputPeer(c)
	if !ok {
		return
	}
	var input runnerSourceChunkInput
	if !a.bindBuildInput(c, &input) {
		return
	}
	if input.Offset == nil || input.Length == nil || *input.Offset < 0 || *input.Length < 1 || *input.Length > runnerSourceChunkLimit {
		a.fail(c, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "offset 必须非负，length 必须为 1–1048576")
		return
	}
	ctx, cancel, ok := a.sourceOperation(c)
	if !ok {
		return
	}
	defer cancel()
	authorize := func() (*domain.RunnerBuildInput, error) {
		var current *domain.RunnerBuildInput
		err := a.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var err error
			current, err = application.AuthorizeRunnerBuildInput(tx, a.RunnerLeaseKey, cert, input.RunnerLeaseProof)
			return err
		})
		return current, err
	}
	binding, err := authorize()
	if err != nil {
		a.runnerError(c, err)
		return
	}
	if *input.Offset >= binding.SourceSizeBytes {
		c.Header("Content-Range", fmt.Sprintf("bytes */%d", binding.SourceSizeBytes))
		a.fail(c, http.StatusRequestedRangeNotSatisfiable, "SOURCE_RANGE_INVALID", "请求偏移超出源码快照范围")
		return
	}
	// The bound source archive is fully verified without holding database locks.
	archive, err := sourcesnapshot.Open(ctx,
		sourcesnapshot.Spec{DataDir: a.DataDir, ProjectID: binding.ProjectID, RepositoryID: binding.RepositoryID, CommitSHA: binding.CommitSHA},
		sourcesnapshot.Metadata{SHA256: binding.SourceSHA256, SizeBytes: binding.SourceSizeBytes, FileCount: binding.SourceFileCount, Format: binding.SourceFormat})
	if err != nil {
		a.fail(c, http.StatusServiceUnavailable, "SOURCE_UNAVAILABLE", "源码快照内容暂不可用")
		return
	}
	defer archive.Close()
	size := min(*input.Length, binding.SourceSizeBytes-*input.Offset)
	chunk := make([]byte, int(size))
	n, err := archive.ReadAt(chunk, *input.Offset)
	if (err != nil && err != io.EOF) || n != len(chunk) || ctx.Err() != nil {
		a.fail(c, http.StatusServiceUnavailable, "SOURCE_UNAVAILABLE", "源码快照内容暂不可用")
		return
	}
	current, err := authorize()
	if err != nil {
		a.runnerError(c, err)
		return
	}
	if !reflect.DeepEqual(binding, current) || ctx.Err() != nil {
		a.fail(c, http.StatusConflict, "SOURCE_CHANGED", "构建输入状态已变化")
		return
	}
	c.Header("Content-Range", fmt.Sprintf("bytes %d-%d/%d", *input.Offset, *input.Offset+size-1, binding.SourceSizeBytes))
	c.Header("X-Saillet-Source-SHA256", binding.SourceSHA256)
	c.Header("X-Saillet-Source-Size", strconv.FormatInt(binding.SourceSizeBytes, 10))
	c.Header("X-Saillet-Execution-Permitted", "false")
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusPartialContent, "application/octet-stream", chunk)
}
