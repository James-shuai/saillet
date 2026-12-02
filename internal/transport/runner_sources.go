package transport

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/sourcesnapshot"
)

const runnerSourceChunkLimit int64 = 1 << 20

// Bound all disk-heavy source preparation and full archive verification. Waiting
// for a slot consumes the same deadline as the operation, never a DB transaction.
var runnerSourceSlots = make(chan struct{}, 4)

func (a *API) sourceProtocolPeer(c *gin.Context) (*x509.Certificate, bool) {
	if !a.RunnerSourcesEnabled || !a.RunnerLeasesEnabled || len(a.RunnerLeaseKey) != 32 || a.DataDir == "" {
		a.fail(c, 503, "RUNNER_SOURCES_DISABLED", "Runner 源码快照交接未启用")
		return nil, false
	}
	// Credentials and byte selection belong in the strictly decoded JSON body.
	if c.Request.URL.RawQuery != "" {
		a.fail(c, 400, "INVALID_REQUEST", "源码快照接口不接受 URL 查询参数")
		return nil, false
	}
	cert, err := a.runnerPeer(c)
	if err != nil {
		a.runnerError(c, err)
		return nil, false
	}
	return cert, true
}
func (a *API) sourceOperation(c *gin.Context) (context.Context, context.CancelFunc, bool) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	select {
	case runnerSourceSlots <- struct{}{}:
		return ctx, func() { <-runnerSourceSlots; cancel() }, true
	case <-ctx.Done():
		cancel()
		a.fail(c, 503, "SOURCE_UNAVAILABLE", "源码快照服务暂不可用")
		return nil, nil, false
	}
}
func (a *API) prepareRunnerSource(c *gin.Context) {
	cert, ok := a.sourceProtocolPeer(c)
	if !ok {
		return
	}
	var proof application.RunnerLeaseProof
	if !a.bind(c, &proof) {
		return
	}
	ctx, cancel, ok := a.sourceOperation(c)
	if !ok {
		return
	}
	defer cancel()
	result, err := application.PrepareRunnerSource(ctx, a.DB, a.DataDir, a.RunnerLeaseKey, cert, proof)
	if err != nil {
		a.runnerError(c, err)
		return
	}
	a.ok(c, http.StatusOK, result)
}

type runnerSourceChunkInput struct {
	application.RunnerLeaseProof
	Offset *int64 `json:"offset"`
	Length *int64 `json:"length"`
}

func (a *API) runnerSourceContent(c *gin.Context) {
	cert, ok := a.sourceProtocolPeer(c)
	if !ok {
		return
	}
	if _, present := c.Request.Header["Range"]; present {
		a.fail(c, 400, "INVALID_REQUEST", "请在 JSON 中指定 offset 和 length")
		return
	}
	var input runnerSourceChunkInput
	if !a.bind(c, &input) {
		return
	}
	if input.Offset == nil || input.Length == nil || *input.Offset < 0 || *input.Length < 1 || *input.Length > runnerSourceChunkLimit {
		a.fail(c, 422, "VALIDATION_FAILED", "offset 必须非负，length 必须为 1–1048576")
		return
	}
	ctx, cancel, ok := a.sourceOperation(c)
	if !ok {
		return
	}
	defer cancel()
	var snapshot *domain.RunnerSourceSnapshot
	authorize := func() (*domain.RunnerSourceSnapshot, error) {
		var current *domain.RunnerSourceSnapshot
		err := a.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var err error
			current, err = application.AuthorizeRunnerSource(tx, a.RunnerLeaseKey, cert, input.RunnerLeaseProof, c.Param("id"))
			return err
		})
		return current, err
	}
	snapshot, err := authorize()
	if err != nil {
		a.runnerError(c, err)
		return
	}
	if *input.Offset >= snapshot.SizeBytes {
		c.Header("Content-Range", fmt.Sprintf("bytes */%d", snapshot.SizeBytes))
		a.fail(c, 416, "SOURCE_RANGE_INVALID", "请求偏移超出源码快照范围")
		return
	}
	// No DB lock is held while Open verifies the complete immutable archive.
	archive, err := sourcesnapshot.Open(ctx, sourcesnapshot.Spec{DataDir: a.DataDir, ProjectID: snapshot.ProjectID, RepositoryID: snapshot.RepositoryID, CommitSHA: snapshot.CommitSHA}, sourcesnapshot.Metadata{SHA256: snapshot.SHA256, SizeBytes: snapshot.SizeBytes, FileCount: snapshot.FileCount, Format: snapshot.Format})
	if err != nil {
		a.fail(c, 503, "SOURCE_UNAVAILABLE", "源码快照内容暂不可用")
		return
	}
	defer archive.Close()
	size := min(*input.Length, snapshot.SizeBytes-*input.Offset)
	chunk := make([]byte, int(size))
	n, err := archive.ReadAt(chunk, *input.Offset)
	if (err != nil && err != io.EOF) || n != len(chunk) || ctx.Err() != nil {
		a.fail(c, 503, "SOURCE_UNAVAILABLE", "源码快照内容暂不可用")
		return
	}
	current, err := authorize()
	if err != nil {
		a.runnerError(c, err)
		return
	}
	if !reflect.DeepEqual(snapshot, current) || ctx.Err() != nil {
		a.fail(c, 409, "SOURCE_CHANGED", "源码快照状态已变化")
		return
	}
	// Authorization applies to the complete buffered chunk immediately before
	// writing. Bytes already sent cannot be recalled after a later cancellation.
	c.Header("Content-Range", fmt.Sprintf("bytes %d-%d/%d", *input.Offset, *input.Offset+size-1, snapshot.SizeBytes))
	c.Header("X-Saillet-Source-SHA256", snapshot.SHA256)
	c.Header("X-Saillet-Source-Size", strconv.FormatInt(snapshot.SizeBytes, 10))
	c.Header("X-Saillet-Execution-Permitted", "false")
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusPartialContent, "application/octet-stream", chunk)
}
func (a *API) runRunnerSourceSnapshots(c *gin.Context) {
	run, ok := a.runByID(c, "read")
	if !ok {
		return
	}
	items := []domain.RunnerSourceSnapshot{}
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		if err := a.pipelineTransaction(tx, c, run.ProjectID, "read"); err != nil {
			return err
		}
		q := tx.Where("project_id = ? AND run_id = ?", run.ProjectID, run.ID).Order("id")
		if cursor := c.Query("cursor"); cursor != "" {
			q = q.Where("id > ?", cursor)
		}
		return q.Limit(101).Find(&items).Error
	})
	if err != nil {
		a.runnerError(c, err)
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, http.StatusOK, gin.H{"items": items, "next_cursor": next})
}
