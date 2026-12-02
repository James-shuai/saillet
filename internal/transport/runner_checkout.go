package transport

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"saillet/internal/application"
	"saillet/internal/domain"
)

// The checkout confirmation records a trusted Runner's verification of fixed
// source data. It never authorizes a build or starts user code.
func (a *API) completeRunnerCheckout(c *gin.Context) {
	if !a.RunnerCheckoutEnabled {
		a.fail(c, http.StatusServiceUnavailable, "RUNNER_CHECKOUT_DISABLED", "Runner 源码确认未启用")
		return
	}
	cert, ok := a.sourceProtocolPeer(c)
	if !ok {
		return
	}
	var input application.RunnerCheckoutInput
	if !a.bindCheckout(c, &input) {
		return
	}
	var result *application.RunnerCheckoutResult
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		result, err = application.CompleteRunnerCheckout(tx, a.RunnerLeaseKey, cert, input)
		return err
	})
	if err != nil {
		a.runnerError(c, err)
		return
	}
	a.ok(c, http.StatusOK, result)
}

// The command uses a flat envelope of identifiers, digest and a ticket.
// Reject duplicate keys before decoding to prevent ambiguous signed input.
func (a *API) bindCheckout(c *gin.Context, input *application.RunnerCheckoutInput) bool {
	invalid := func() bool {
		a.fail(c, http.StatusBadRequest, "INVALID_REQUEST", "请求格式无效或包含重复、未知字段")
		return false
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
	seen := map[string]bool{}
	for keys.More() {
		token, err := keys.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return invalid()
		}
		seen[key] = true
		var rawValue json.RawMessage
		if err = keys.Decode(&rawValue); err != nil {
			return invalid()
		}
	}
	closing, err := keys.Token()
	if err != nil || closing != json.Delim('}') {
		return invalid()
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(input) != nil || decoder.Decode(new(any)) != io.EOF {
		return invalid()
	}
	return true
}

// Project readers can see historic output metadata even after confirmation is
// disabled. Authentication and project membership are checked again in the
// read transaction; source bytes and tickets are never returned here.
func (a *API) runRunnerCheckoutOutputs(c *gin.Context) {
	run, ok := a.runByID(c, "read")
	if !ok {
		return
	}
	items := []domain.RunnerCheckoutOutput{}
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		if err := a.pipelineTransaction(tx, c, run.ProjectID, "read"); err != nil {
			return err
		}
		query := tx.Where("project_id = ? AND run_id = ?", run.ProjectID, run.ID).Order("id")
		if cursor := c.Query("cursor"); cursor != "" {
			query = query.Where("id > ?", cursor)
		}
		return query.Limit(101).Find(&items).Error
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
