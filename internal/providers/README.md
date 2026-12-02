# External Git readers

This package implements bounded, read-only requests to administrator-registered
HTTPS API endpoints. It never executes Git or a shell, follows clone URLs, or
accepts a repository-provided command. Provider responses and documentation are
untrusted data.

| Provider | API base example | Implemented capabilities |
| --- | --- | --- |
| GitHub | `https://api.github.com` or an Enterprise API base ending in `/api/v3` | Validate credential, list accessible repositories, list branches/tags, resolve a ref to SHA-1 |
| GitLab | `https://gitlab.example.com/api/v4` | Validate credential, list member repositories, list branches/tags, resolve a ref to SHA-1 |
| Generic HTTPS Git | `https://git.example.com` plus a registered `RepositoryURL` | Validate access to that repository, read advertised branches/tags, resolve advertised refs/SHA-1 |
| Gitee | `https://gitee.com/api/v5` | Configuration only; network operations return `capability_not_supported` |
| Codeup | An administrator-registered HTTPS endpoint | Configuration only; network operations return `capability_not_supported` |

`NewClient(config, Credential{})` validates configuration without making network
requests. An actual read requires a credential. GitHub uses a Bearer header;
GitLab uses `PRIVATE-TOKEN`; generic Git uses HTTP Basic with the supplied
username (default `git`). Tokens never enter query parameters. API error bodies
and request errors are not reflected into public messages.

Gitee's official v5 schema currently declares `access_token` in query parameters.
A supported header authentication contract was not established during this
implementation, so Gitee network capabilities are deliberately unavailable.
Codeup's verified official Go SDK uses AK-signed ROA requests and an
`accessToken` query parameter for its older `/repository/list` API. A supported
PAT header API contract was not established. Neither adapter guesses endpoints
or sends tokens in URLs. Both may be configured in anticipation of a verified
adapter and report all capability flags as false.

Generic Git implements smart HTTP protocol v0/v1 SHA-1 `info/refs` discovery.
It requires a valid service announcement, framing, refs, and terminal flush.
It handles annotated tag peeling and HEAD. Only the configured repository may
receive its credential. Full unadvertised SHAs cannot be verified with this
protocol and return `capability_not_supported`. A short branch name takes
precedence over an identically named tag. Generic repository discovery, Git
cloning, SHA-256 repositories, SSH, webhooks, and status reporting are not
implemented. Clone/SSH/webhook/status capability flags remain false for every
provider. Public clone URLs are sanitized metadata only; an API token is never
sent to them.

Endpoint registration requires a complete HTTPS host and canonical path, with
no embedded credential, query, fragment, or redirect. The origin and base path
are fixed. RFC1918, ULA, and CGNAT destinations additionally require a canonical
administrator CIDR grant. Loopback, link-local, known cloud metadata addresses,
multicast, documentation/reserved ranges, and IP transition mechanisms are
always denied, even with such a grant. Every dial resolves and validates every
DNS address, then connects to a validated literal IP with normal hostname TLS
verification. Keep-alive, environment proxies, redirects, and automatic
compression are disabled. A caller cannot replace this transport through the
public constructor.

Requests have 15-second timeouts, an eight-request package concurrency limit,
32 KiB response header limits, 2 MiB response body limits, and strict response
MIME/JSON checks. API pages contain at most 50 records. Numeric page cursors are
bound to provider, repository, and operation; arbitrary upstream pagination URLs
are never followed. Cursors are bounds checks, not authorization claims; the
application must independently check organization and project access for every
request. Branches/tags may change between pages, including generic Git pages,
so pagination does not guarantee a remote snapshot.

Official protocol references used:

- [GitHub REST authentication](https://docs.github.com/en/rest/authentication/authenticating-to-the-rest-api)
- [GitHub repository and commit APIs](https://docs.github.com/en/rest/repos)
- [GitLab REST authentication](https://docs.gitlab.com/api/rest/authentication/)
- [GitLab projects API](https://docs.gitlab.com/api/projects/)
- [GitLab branches](https://docs.gitlab.com/api/branches/), [tags](https://docs.gitlab.com/api/tags/), and [commits](https://docs.gitlab.com/api/commits/)
- [Git smart HTTP protocol](https://git-scm.com/docs/http-protocol)
- [Git protocol capabilities](https://git-scm.com/docs/protocol-capabilities)
- [Gitee official API schema](https://gitee.com/api/v5/doc_json) and [OAuth documentation](https://gitee.com/api/v5/oauth_doc)
- [Alibaba official DevOps Go SDK, ListRepositoriesWithOptions](https://github.com/aliyun/alibabacloud-go-sdk/blob/master/devops-20210625/client/client.go)

Package tests use HTTP transport fixtures and a local TLS fixture. The latter
injects a public DNS result and fixture-only dial mapping; production policy
still denies loopback. Tests never require actual provider tokens.

```sh
go test -race ./internal/providers
go vet ./internal/providers
```
