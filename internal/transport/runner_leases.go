package transport

import (
	"crypto/x509"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"saillet/internal/application"
	"saillet/internal/domain"
)

// RunnerProtocolOptions enables only pre-execution reservations. The key must
// be stable across restarts and never supplied by a Runner or browser request.
type RunnerProtocolOptions struct {
	LeaseKey              []byte
	LeasesEnabled         bool
	SourcesEnabled        bool
	CheckoutEnabled       bool
	BuildInputsEnabled    bool
	ExecutionFactsEnabled bool
	DataDir               string
}

func (a *API) registerLeaseReadRoutes(auth *gin.RouterGroup) {
	auth.GET("/runs/:id/leases", a.runRunnerLeases)
	auth.GET("/runs/:id/source-snapshots", a.runRunnerSourceSnapshots)
	auth.GET("/runs/:id/checkout-outputs", a.runRunnerCheckoutOutputs)
	auth.GET("/projects/:id/leases", a.projectRunnerLeases)
}
func registerRunnerLeaseRoutes(r *gin.Engine, a *API) {
	r.POST("/runner/v1/claim", a.claimRunnerLease)
	r.POST("/runner/v1/build-inputs/claim", a.claimRunnerBuildInput)
	r.POST("/runner/v1/build-inputs/source", a.runnerBuildInputSource)
	r.POST("/runner/v1/build-inputs/content", a.runnerBuildInputContent)
	r.POST("/runner/v1/heartbeat", a.heartbeatRunnerLease)
	r.POST("/runner/v1/release", a.releaseRunnerLease)
	r.GET("/runner/v1/leases/:id", a.runnerLease)
	r.POST("/runner/v1/source-snapshots", a.prepareRunnerSource)
	r.POST("/runner/v1/checkout/complete", a.completeRunnerCheckout)
	r.POST("/runner/v1/source-snapshots/:id/content", a.runnerSourceContent)
}
func (a *API) leaseProtocolPeer(c *gin.Context) (*x509.Certificate, bool) {
	if !a.RunnerLeasesEnabled || len(a.RunnerLeaseKey) < 32 {
		a.fail(c, 503, "RUNNER_LEASES_DISABLED", "Runner 作业预留未启用")
		return nil, false
	}
	cert, err := a.runnerPeer(c)
	if err != nil {
		a.runnerError(c, err)
		return nil, false
	}
	return cert, true
}
func (a *API) claimRunnerLease(c *gin.Context) {
	cert, ok := a.leaseProtocolPeer(c)
	if !ok {
		return
	}
	var input application.RunnerClaimInput
	if !a.bind(c, &input) {
		return
	}
	var result *application.RunnerLeaseResult
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		result, err = application.ClaimRunnerLease(tx, a.RunnerLeaseKey, cert, input)
		return err
	})
	if err != nil {
		a.runnerError(c, err)
		return
	}
	a.ok(c, http.StatusOK, result)
}
func (a *API) heartbeatRunnerLease(c *gin.Context) {
	cert, ok := a.leaseProtocolPeer(c)
	if !ok {
		return
	}
	var input application.RunnerLeaseProof
	if !a.bind(c, &input) {
		return
	}
	var result *application.RunnerLeaseResult
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		result, err = application.HeartbeatRunnerLease(tx, a.RunnerLeaseKey, cert, input)
		return err
	})
	if err != nil {
		a.runnerError(c, err)
		return
	}
	a.ok(c, http.StatusOK, result)
}
func (a *API) releaseRunnerLease(c *gin.Context) {
	cert, ok := a.leaseProtocolPeer(c)
	if !ok {
		return
	}
	var input application.RunnerLeaseProof
	if !a.bind(c, &input) {
		return
	}
	var result *application.RunnerLeaseResult
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		result, err = application.ReleaseRunnerLease(tx, a.RunnerLeaseKey, cert, input)
		return err
	})
	if err != nil {
		a.runnerError(c, err)
		return
	}
	a.ok(c, http.StatusOK, result)
}
func (a *API) runnerLease(c *gin.Context) {
	cert, ok := a.leaseProtocolPeer(c)
	if !ok {
		return
	}
	var lease *domain.RunnerLease
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		lease, err = application.GetRunnerLease(tx, cert, c.Param("id"))
		return err
	})
	if err != nil {
		a.runnerError(c, err)
		return
	}
	a.ok(c, http.StatusOK, gin.H{"lease": lease, "execution_permitted": false})
}
func (a *API) runRunnerLeases(c *gin.Context) {
	run, ok := a.runByID(c, "read")
	if !ok {
		return
	}
	a.readRunnerLeases(c, run.ProjectID, run.ID)
}
func (a *API) projectRunnerLeases(c *gin.Context) {
	project := c.Param("id")
	if !a.pipelineProject(c, project, "read") {
		return
	}
	a.readRunnerLeases(c, project, "")
}
func (a *API) readRunnerLeases(c *gin.Context, project, run string) {
	items := []domain.RunnerLease{}
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		if err := a.pipelineTransaction(tx, c, project, "read"); err != nil {
			return err
		}
		query := tx.Where("project_id = ?", project).Order("id")
		if run != "" {
			query = query.Where("run_id = ?", run)
		}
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
