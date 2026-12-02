package providers

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func assertCode(t *testing.T, err error, code string) {
	t.Helper()
	var providerErr *Error
	if !errors.As(err, &providerErr) || providerErr.Code != code {
		t.Fatalf("error = %v, want code %s", err, code)
	}
}
func testClient(t *testing.T, provider, base string) *Client {
	t.Helper()
	c, err := NewClient(Config{Provider: provider, Endpoint: EndpointPolicy{BaseURL: base}, RepositoryURL: base + "/team/app.git"}, Credential{Username: "reader", Secret: "private-token"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func response(status int, mime, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {mime}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}
func mockHTTP(c *Client, f roundTripFunc) { c.http = &http.Client{Transport: f} }

func TestEndpointPolicies(t *testing.T) {
	for _, endpoint := range []string{"http://git.example.com", "https://user:secret@git.example.com", "https://git.example.com/?token=x", "https://git.example.com/#x", "https://git.example.com?", "https://git.example.com:", "https://git.example.com:70000", "https://git.example.com//v4", "https://git.example.com/a/../v4", "https://git.example.com/%2e%2e", "https://.example.com", "https://git..example.com", "https://-git.example.com", "https://git.example.com\\evil", "https://localhost", "https://a.localhost", "https://127.0.0.1", "https://[::1]", "https://169.254.169.254", "https://metadata.google.internal", "https://168.63.129.16", "https://[64:ff9b::7f00:1]", "https://[2002:7f00:1::]"} {
		t.Run(endpoint, func(t *testing.T) {
			if err := ValidateEndpoint(EndpointPolicy{BaseURL: endpoint}); err == nil {
				t.Fatal("accepted unsafe or malformed endpoint")
			}
		})
	}
	for _, policy := range []EndpointPolicy{
		{BaseURL: "https://api.github.com"},
		{BaseURL: "https://git.example.com/api/v4/"},
		{BaseURL: "https://10.1.2.3:8443", AllowedCIDRs: []string{"10.1.0.0/16"}},
		{BaseURL: "https://[fd00::1]", AllowedCIDRs: []string{"fd00::/8"}},
	} {
		if err := ValidateEndpoint(policy); err != nil {
			t.Fatalf("valid policy %v: %v", policy, err)
		}
	}
	for _, policy := range []EndpointPolicy{
		{BaseURL: "https://10.1.2.3"},
		{BaseURL: "https://10.1.2.3", AllowedCIDRs: []string{"10.2.0.0/16"}},
		{BaseURL: "https://git.example.com", AllowedCIDRs: []string{"0.0.0.0/0"}},
		{BaseURL: "https://git.example.com", AllowedCIDRs: []string{"127.0.0.0/8"}},
		{BaseURL: "https://git.example.com", AllowedCIDRs: []string{"10.1.2.3/16"}},
		{BaseURL: "https://git.example.com", AllowedCIDRs: []string{"8.8.8.0/24"}},
	} {
		if err := ValidateEndpoint(policy); err == nil {
			t.Fatalf("accepted invalid policy: %+v", policy)
		}
	}
}

type fakeResolver struct {
	ips   []netip.Addr
	calls int
	err   error
}

func (r *fakeResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.calls++
	return r.ips, r.err
}

type fakeDialer struct{ targets []string }

func (d *fakeDialer) DialContext(_ context.Context, _ string, address string) (net.Conn, error) {
	d.targets = append(d.targets, address)
	a, b := net.Pipe()
	_ = b.Close()
	return a, nil
}
func TestSafeDialerChecksEveryAddressAndPinsLiteralIP(t *testing.T) {
	resolver := &fakeResolver{ips: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	dialer := &fakeDialer{}
	dial := safeDialer("git.example.com", "443", nil, resolver, dialer)
	conn, err := dial(context.Background(), "tcp", "git.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if len(dialer.targets) != 1 || dialer.targets[0] != "8.8.8.8:443" {
		t.Fatalf("not pinned: %v", dialer.targets)
	}
	resolver.ips = []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1")}
	_, err = dial(context.Background(), "tcp", "git.example.com:443")
	assertCode(t, err, "endpoint_denied")
	if len(dialer.targets) != 1 {
		t.Fatal("dialed mixed DNS destination")
	}
	resolver.ips = []netip.Addr{netip.MustParseAddr("10.1.2.3")}
	_, err = dial(context.Background(), "tcp", "git.example.com:443")
	assertCode(t, err, "endpoint_denied")
	dial = safeDialer("git.example.com", "443", []string{"10.1.0.0/16"}, resolver, dialer)
	conn, err = dial(context.Background(), "tcp", "git.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	resolver.ips = []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}
	_, err = dial(context.Background(), "tcp", "git.example.com:443")
	assertCode(t, err, "endpoint_denied")
	_, err = dial(context.Background(), "tcp", "other.example.com:443")
	assertCode(t, err, "endpoint_denied")
	_, err = dial(context.Background(), "tcp", "git.example.com:8443")
	assertCode(t, err, "endpoint_denied")
	for _, ip := range []string{"169.254.169.254", "168.63.129.16", "::1", "100.100.100.200", "fd00:ec2::254"} {
		// Known cloud metadata destinations remain blocked under any CIDR grant.
		if addressAllowed(netip.MustParseAddr(ip), []string{"100.64.0.0/10", "fd00::/8"}) {
			t.Fatalf("unsafe IP allowed: %s", ip)
		}
	}
}

type fixtureDialer struct {
	target string
	calls  int
}

func (d *fixtureDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.calls++
	if address != "8.8.8.8:443" {
		return nil, errors.New("not a pinned test target")
	}
	return (&net.Dialer{}).DialContext(ctx, network, d.target)
}
func TestRealTLSRequestRevalidatesDNSAndBlocksRedirects(t *testing.T) {
	received := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received++
		if r.Header.Get("Authorization") != "Bearer private-token" {
			t.Error("missing credential")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://elsewhere.example.com/user", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, `{"id":1}`)
	}))
	defer server.Close()
	c := testClient(t, "github", "https://example.com")
	transport := c.http.Transport.(*http.Transport)
	if transport.Proxy != nil || !transport.DisableKeepAlives || transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("unsafe transport defaults")
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	transport.TLSClientConfig.RootCAs = roots
	resolver := &fakeResolver{ips: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	dialer := &fixtureDialer{target: server.Listener.Addr().String()}
	transport.DialContext = safeDialer("example.com", "443", nil, resolver, dialer)
	if err := c.ValidateCredential(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, _, err := c.fetch(context.Background(), c.apiURL("/redirect", nil), "application/json")
	assertCode(t, err, "endpoint_denied")
	if received != 2 {
		t.Fatalf("unexpected redirect follow: %d", received)
	}
	resolver.ips = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	err = c.ValidateCredential(context.Background())
	assertCode(t, err, "endpoint_denied")
	if received != 2 || dialer.calls != 2 || resolver.calls != 3 {
		t.Fatalf("DNS not revalidated: receives=%d dials=%d resolves=%d", received, dialer.calls, resolver.calls)
	}
}

func TestProviderRoutesAuthenticationAndPagination(t *testing.T) {
	for _, provider := range []string{"github", "gitlab"} {
		t.Run(provider, func(t *testing.T) {
			base := "https://git.example.com/api/v4"
			c := testClient(t, provider, base)
			calls := 0
			mockHTTP(c, func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Host != "git.example.com" || strings.Contains(r.URL.RawQuery, "private-token") {
					t.Fatal("credential in URL or wrong host")
				}
				switch provider {
				case "gitlab":
					if r.Header.Get("PRIVATE-TOKEN") != "private-token" {
						t.Fatal("missing GitLab header")
					}
				case "github":
					if r.Header.Get("Authorization") != "Bearer private-token" || r.Header.Get("X-GitHub-Api-Version") == "" {
						t.Fatal("missing GitHub headers")
					}
				}
				if strings.HasSuffix(r.URL.Path, "/user") {
					return response(200, "application/json", `{"id":12}`), nil
				}
				if calls == 2 {
					if r.URL.Query().Get("per_page") != "50" {
						t.Fatal("page limit missing")
					}
					if provider == "gitlab" {
						if r.URL.Path != "/api/v4/projects" || r.URL.Query().Get("membership") != "true" {
							t.Fatal(r.URL)
						}
						out := response(200, "application/json", `[{"id":123,"name":"app","path_with_namespace":"team/app","http_url_to_repo":"https://clone.example.com/team/app.git","default_branch":"main"}]`)
						out.Header.Set("X-Next-Page", "2")
						return out, nil
					}
					if r.URL.Path != "/api/v4/user/repos" {
						t.Fatal(r.URL)
					}
					out := response(200, "application/json", `[{"id":123,"name":"app","full_name":"team/app","clone_url":"https://clone.example.com/team/app.git","default_branch":"main"}]`)
					out.Header.Set("Link", `<https://evil.example.com/repos?secret=x>; rel="next"`)
					return out, nil
				}
				if calls == 3 {
					if r.URL.Query().Get("page") != "2" || r.URL.Host != "git.example.com" {
						t.Fatal("followed arbitrary pagination URL")
					}
					return response(200, "application/json", "[]"), nil
				}
				if calls == 4 || calls == 5 {
					suffix := "/branches"
					shaField := "sha"
					prefix := "/api/v4/repos/team/app"
					if provider == "gitlab" {
						prefix = "/api/v4/projects/123/repository"
						shaField = "id"
					}
					if calls == 5 {
						suffix = "/tags"
					}
					if r.URL.Path != prefix+suffix {
						t.Fatalf("wrong ref route %s", r.URL)
					}
					return response(200, "application/json", fmt.Sprintf(`[{"name":"release/v1","commit":{"%s":"%s"}}]`, shaField, strings.Repeat("a", 40))), nil
				}
				expected := "/api/v4/repos/team/app/commits/release%2Fv1"
				field := "sha"
				if provider == "gitlab" {
					expected = "/api/v4/projects/123/repository/commits/release%2Fv1"
					field = "id"
				}
				if r.URL.EscapedPath() != expected {
					t.Fatalf("escaped ref lost: %s", r.URL.EscapedPath())
				}
				return response(200, "application/json", fmt.Sprintf(`{"%s":"%s"}`, field, strings.Repeat("B", 40))), nil
			})
			ctx := context.Background()
			if err := c.ValidateCredential(ctx); err != nil {
				t.Fatal(err)
			}
			repos, err := c.ListRepositories(ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			if len(repos.Items) != 1 || repos.NextCursor == "" || repos.Items[0].CloneURL != "https://clone.example.com/team/app.git" {
				t.Fatalf("bad repositories: %+v", repos)
			}
			if _, err = c.ListRepositories(ctx, repos.NextCursor); err != nil {
				t.Fatal(err)
			}
			refs, err := c.ListRefs(ctx, repos.Items[0].ID, "")
			if err != nil {
				t.Fatal(err)
			}
			if len(refs.Items) != 1 || refs.Items[0].Name != "refs/heads/release/v1" || refs.NextCursor == "" {
				t.Fatalf("bad branch: %+v", refs)
			}
			tags, err := c.ListRefs(ctx, repos.Items[0].ID, refs.NextCursor)
			if err != nil {
				t.Fatal(err)
			}
			if len(tags.Items) != 1 || tags.Items[0].Kind != "tag" || tags.NextCursor != "" {
				t.Fatalf("bad tag: %+v", tags)
			}
			sha, err := c.ResolveCommit(ctx, repos.Items[0].ID, "refs/heads/release/v1")
			if err != nil || sha != strings.Repeat("b", 40) {
				t.Fatalf("commit=%s err=%v", sha, err)
			}
		})
	}
}

func TestResponsesAreBoundedAndErrorsDoNotLeakCredentials(t *testing.T) {
	for _, tc := range []struct {
		name             string
		status           int
		mime, body, code string
	}{
		{"unauthorized", 401, "application/json", `{"message":"private-token"}`, "provider_authentication_failed"},
		{"rate limit", 429, "application/json", "private-token", "provider_rate_limited"},
		{"redirect", 302, "text/html", "private-token", "endpoint_denied"},
		{"upstream error", 500, "text/html", "private-token", "provider_unavailable"},
		{"wrong MIME", 200, "text/html", `{"id":1}`, "provider_unavailable"},
		{"invalid JSON", 200, "application/json", "private-token", "provider_unavailable"},
		{"trailing JSON", 200, "application/json", `{"id":1}{"id":2}`, "provider_unavailable"},
		{"invalid identity", 200, "application/json", `{}`, "provider_unavailable"},
		{"malformed identity", 200, "application/json", `{"id":{"unexpected":true}}`, "provider_unavailable"},
		{"large body", 200, "application/json", strings.Repeat("x", maxResponseBytes+1), "response_too_large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient(t, "github", "https://git.example.com")
			mockHTTP(c, func(*http.Request) (*http.Response, error) { return response(tc.status, tc.mime, tc.body), nil })
			err := c.ValidateCredential(context.Background())
			assertCode(t, err, tc.code)
			if strings.Contains(err.Error(), "private-token") {
				t.Fatal("leaked token in public error")
			}
		})
	}
	c := testClient(t, "github", "https://git.example.com")
	mockHTTP(c, func(*http.Request) (*http.Response, error) { t.Fatal("network should not be called"); return nil, nil })
	c.credential.Secret = ""
	assertCode(t, c.ValidateCredential(context.Background()), "provider_authentication_failed")
	c.credential.Secret = "token\r\nInjected: value"
	assertCode(t, c.ValidateCredential(context.Background()), "provider_authentication_failed")
	c.credential.Secret = "private-token"
	outside, _ := url.Parse("https://elsewhere.example.com/user")
	_, _, err := c.fetch(context.Background(), outside, "application/json")
	assertCode(t, err, "endpoint_denied")
}

func TestCursorBindingsAndRepositorySanitization(t *testing.T) {
	c := testClient(t, "github", "https://git.example.com")
	for _, raw := range []string{"https://evil.example.com/next", nextCursor(cursor{Provider: "gitlab", Repository: "team/app", Kind: "branches", Page: 1}), nextCursor(cursor{Provider: "github", Repository: "other/app", Kind: "branches", Page: 1}), nextCursor(cursor{Provider: "github", Repository: "team/app", Kind: "branches", Page: 10001})} {
		_, err := c.ListRefs(context.Background(), "team/app", raw)
		assertCode(t, err, "invalid_cursor")
	}
	for _, repo := range []string{"../app", "team/app/other", "team/app?secret=x", "team/%2e%2e"} {
		if _, err := c.repositoryPath(repo); err == nil {
			t.Fatalf("accepted repository %s", repo)
		}
	}
	for _, raw := range []string{"https://user:secret@git.example.com/a.git", "https://git.example.com/a.git?secret=x", "https://git.example.com/a.git#token", "ssh://git@git.example.com/a.git", "file:///a.git"} {
		if safeCloneURL(raw) != "" {
			t.Fatalf("unsafe clone URL echoed: %s", raw)
		}
	}
	if safeCloneURL("https://clone.example.com/a.git") == "" {
		t.Fatal("legitimate separate clone origin rejected")
	}
}

func pkt(payload string) string { return fmt.Sprintf("%04x%s", len(payload)+4, payload) }
func advertised(records ...string) string {
	out := pkt("# service=git-upload-pack\n") + "0000"
	for _, r := range records {
		out += pkt(r)
	}
	return out + "0000"
}
func TestGenericAdvertisementAndRegisteredRepository(t *testing.T) {
	a, b, csha := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	body := advertised(a+" HEAD\x00multi_ack symref=HEAD:refs/heads/main\n", a+" refs/heads/main\n", b+" refs/tags/v1\n", csha+" refs/tags/v1^{}\n")
	refs, head, err := parseAdvertisement([]byte(body))
	if err != nil || len(refs) != 2 || head != a || refs[1].Commit != csha {
		t.Fatalf("refs=%+v head=%s err=%v", refs, head, err)
	}
	client := testClient(t, "generic", "https://git.example.com")
	requests := 0
	mockHTTP(client, func(r *http.Request) (*http.Response, error) {
		requests++
		user, pass, ok := r.BasicAuth()
		if !ok || user != "reader" || pass != "private-token" || r.URL.Path != "/team/app.git/info/refs" || r.URL.RawQuery != "service=git-upload-pack" {
			t.Fatalf("invalid smart Git request: %v", r.URL)
		}
		return response(200, gitAdvertisementType, body), nil
	})
	ctx := context.Background()
	repo := client.config.RepositoryURL
	if err := client.ValidateCredential(ctx); err != nil {
		t.Fatal(err)
	}
	page, err := client.ListRefs(ctx, repo, "")
	if err != nil || len(page.Items) != 2 || page.NextCursor != "" {
		t.Fatalf("page=%+v err=%v", page, err)
	}
	for ref, want := range map[string]string{"HEAD": a, "main": a, "refs/heads/main": a, "v1": csha, "refs/tags/v1": csha, a: a} {
		got, err := client.ResolveCommit(ctx, repo, ref)
		if err != nil || got != want {
			t.Fatalf("%s => %s, %v", ref, got, err)
		}
	}
	_, err = client.ResolveCommit(ctx, repo, strings.Repeat("d", 40))
	assertCode(t, err, "capability_not_supported")
	before := requests
	for _, other := range []string{"https://git.example.com/team/other.git", "https://evil.example.com/team/app.git", "https://git.example.com/team/app.git?token=x"} {
		_, err := client.ListRefs(ctx, other, "")
		assertCode(t, err, "invalid_repository")
	}
	if requests != before {
		t.Fatal("sent credentials to unregistered repository")
	}
	if _, err := client.ListRepositories(ctx, ""); err == nil {
		t.Fatal("generic discovery claimed")
	}
}

func TestGenericMalformedProtocolAndPagination(t *testing.T) {
	sha := strings.Repeat("a", 40)
	for _, body := range []string{
		"", "zzzz", "0001", pkt("# service=git-upload-pack\n"),
		advertised("version 2\n"), advertised("version 1\n", "version 1\n"),
		advertised("not-a-sha refs/heads/main\n"),
		advertised(sha + " refs/heads/../main\n"), advertised(sha+" refs/heads/a\x00cap\n", sha+" refs/heads/b\x00cap\n"),
		advertised(sha+" refs/heads/a\n", sha+" refs/heads/a\n"), advertised(sha + " refs/tags/v1^{}\n"),
		advertised(sha+" refs/heads/a\n") + "garbage", advertised(zeroSHA + " refs/heads/a\n"),
	} {
		if _, _, err := parseAdvertisement([]byte(body)); err == nil {
			t.Fatalf("accepted invalid advertisement: %q", body)
		}
	}
	if refs, _, err := parseAdvertisement([]byte(advertised(zeroSHA + " capabilities^{}\x00report-status\n"))); err != nil || len(refs) != 0 {
		t.Fatalf("empty repo: %v %v", refs, err)
	}
	if refs, _, err := parseAdvertisement([]byte(advertised("version 1\n", sha+" refs/heads/main\x00multi_ack\n"))); err != nil || len(refs) != 1 {
		t.Fatalf("v1: %v %v", refs, err)
	}
	records := make([]string, 51)
	for i := range records {
		records[i] = sha + fmt.Sprintf(" refs/heads/branch-%02d\n", i)
	}
	client := testClient(t, "generic", "https://git.example.com")
	mockHTTP(client, func(*http.Request) (*http.Response, error) {
		return response(200, gitAdvertisementType, advertised(records...)), nil
	})
	first, err := client.ListRefs(context.Background(), client.config.RepositoryURL, "")
	if err != nil || len(first.Items) != 50 || first.NextCursor == "" {
		t.Fatalf("first=%+v err=%v", first, err)
	}
	last, err := client.ListRefs(context.Background(), client.config.RepositoryURL, first.NextCursor)
	if err != nil || len(last.Items) != 1 || last.NextCursor != "" {
		t.Fatalf("last=%+v err=%v", last, err)
	}
}

func TestUnsupportedCapabilitiesAreHonest(t *testing.T) {
	for _, pending := range []string{"codeup", "gitee"} {
		client, err := NewClient(Config{Provider: pending, Endpoint: EndpointPolicy{BaseURL: "https://git.example.com"}}, Credential{})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(client.Capabilities())
		if strings.Contains(string(raw), "true") {
			t.Fatalf("unverified %s capabilities claimed: %s", pending, raw)
		}
		ctx := context.Background()
		assertCode(t, client.ValidateCredential(ctx), "capability_not_supported")
		_, err = client.ListRepositories(ctx, "")
		assertCode(t, err, "capability_not_supported")
		_, err = client.ListRefs(ctx, "1", "")
		assertCode(t, err, "capability_not_supported")
		_, err = client.ResolveCommit(ctx, "1", "main")
		assertCode(t, err, "capability_not_supported")
		assertCode(t, client.RegisterWebhook(ctx), "capability_not_supported")
		assertCode(t, client.ReportStatus(ctx), "capability_not_supported")
	}
	for _, provider := range []string{"github", "gitlab", "generic"} {
		c := testClient(t, provider, "https://git.example.com")
		cap := c.Capabilities()
		if cap.Clone || cap.SSH || cap.Webhooks || cap.ReportStatus {
			t.Fatalf("unimplemented capabilities claimed: %+v", cap)
		}
	}
}

func TestClientCopiesEndpointPolicyAndRejectsNullLists(t *testing.T) {
	policy := EndpointPolicy{BaseURL: "https://git.example.com", AllowedCIDRs: []string{"10.1.0.0/16"}}
	c, err := NewClient(Config{Provider: "github", Endpoint: policy}, Credential{Secret: "private-token"})
	if err != nil {
		t.Fatal(err)
	}
	policy.AllowedCIDRs[0] = "127.0.0.0/8"
	if c.config.Endpoint.AllowedCIDRs[0] != "10.1.0.0/16" {
		t.Fatal("caller can mutate client endpoint grants")
	}
	mockHTTP(c, func(*http.Request) (*http.Response, error) { return response(200, "application/json", "null"), nil })
	_, err = c.ListRepositories(context.Background(), "")
	assertCode(t, err, "provider_unavailable")
	_, err = c.ListRefs(context.Background(), "team/app", "")
	assertCode(t, err, "provider_unavailable")
	mockHTTP(c, func(r *http.Request) (*http.Response, error) { return nil, r.Context().Err() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = c.fetch(ctx, c.apiURL("/user", nil), "application/json")
	// Even a test transport must receive the cancelled context if an available
	// concurrency slot wins the selection.
	if err == nil {
		t.Fatal("cancelled request accepted")
	}
}
