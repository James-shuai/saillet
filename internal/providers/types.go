// Package providers implements explicitly registered, bounded external Git readers.
// It never executes server-side user commands or returns credentials in metadata.
package providers

import "context"

type EndpointPolicy struct {
	BaseURL      string   `json:"base_url"`
	AllowedCIDRs []string `json:"allowed_cidrs"`
}
type Credential struct{ Username, Secret string }
type Config struct {
	Provider       string
	OrganizationID string
	Endpoint       EndpointPolicy
	RepositoryURL  string
}
type CapabilitySet struct {
	RepositoryDiscovery bool `json:"repository_discovery"`
	ReadRefs            bool `json:"read_refs"`
	ResolveCommit       bool `json:"resolve_commit"`
	Webhooks            bool `json:"webhooks"`
	ReportStatus        bool `json:"report_status"`
	Clone               bool `json:"clone"`
	SSH                 bool `json:"ssh"`
}
type Repository struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	CloneURL      string `json:"clone_url"`
	DefaultBranch string `json:"default_branch"`
}
type Ref struct {
	Name   string `json:"name"`
	Commit string `json:"commit"`
	Kind   string `json:"kind"`
}
type RepositoryPage struct {
	Items      []Repository `json:"items"`
	NextCursor string       `json:"next_cursor"`
}
type RefPage struct {
	Items      []Ref  `json:"items"`
	NextCursor string `json:"next_cursor"`
}
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string           { return e.Message }
func failure(code, message string) error { return &Error{Code: code, Message: message} }
func unsupported() error {
	return failure("capability_not_supported", "此提供方尚不支持该能力")
}
func (c *Client) Capabilities() CapabilitySet {
	if c.config.Provider == "codeup" || c.config.Provider == "gitee" {
		return CapabilitySet{}
	}
	return CapabilitySet{RepositoryDiscovery: c.config.Provider != "generic", ReadRefs: true, ResolveCommit: true}
}
func (c *Client) RegisterWebhook(context.Context) error { return unsupported() }
func (c *Client) ReportStatus(context.Context) error    { return unsupported() }
