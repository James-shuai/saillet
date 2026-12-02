package providers

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Public destinations are limited to the registered HTTPS origin and path.
// Private destinations require an additional explicit administrator CIDR grant.
// No grant can allow loopback, link-local, metadata, multicast or transition IPs.
var neverNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"), netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"), netip.MustParsePrefix("5f00::/16"),
}

func forbiddenAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return true
	}
	if ip == netip.MustParseAddr("168.63.129.16") || ip == netip.MustParseAddr("100.100.100.200") || ip == netip.MustParseAddr("fd00:ec2::254") {
		return true
	} // Cloud platform and metadata service addresses.
	for _, network := range neverNetworks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}
func cleanHTTPS(raw string) (*url.URL, error) {
	if len(raw) > 2048 || raw == "" {
		return nil, failure("invalid_endpoint", "请填写已登记的 HTTPS 地址")
	}
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return nil, failure("invalid_endpoint", "地址包含无效字符")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" || strings.Contains(raw, "\\") {
		return nil, failure("invalid_endpoint", "仅接受不含凭证、查询和片段的 HTTPS 地址")
	}
	host := strings.ToLower(u.Hostname())
	if strings.HasSuffix(host, ".") || strings.Contains(host, "%") || host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "metadata.google.internal" || host == "instance-data.ec2.internal" {
		return nil, failure("endpoint_denied", "不能登记本机或云元数据地址")
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, failure("invalid_endpoint", "HTTPS 端口无效")
	}
	if port := u.Port(); port != "" {
		n, e := strconv.Atoi(port)
		if e != nil || n < 1 || n > 65535 {
			return nil, failure("invalid_endpoint", "HTTPS 端口无效")
		}
	}
	if strings.Contains(u.Path, "//") || strings.Contains(u.Path, "..") || u.Path != "" && path.Clean(u.Path) != "/" && path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/") {
		return nil, failure("invalid_endpoint", "地址路径不规范")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if forbiddenAddress(ip) {
			return nil, failure("endpoint_denied", "不能登记本机、特殊网络或云元数据地址")
		}
	} else {
		for _, r := range host {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
				return nil, failure("invalid_endpoint", "请使用有效域名或 IP 地址")
			}
		}
		if len(host) > 253 {
			return nil, failure("invalid_endpoint", "域名长度无效")
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
				return nil, failure("invalid_endpoint", "域名标签无效")
			}
		}
		if !strings.Contains(host, ".") {
			return nil, failure("invalid_endpoint", "域名必须为完整域名")
		}
	}
	u.Scheme = "https"
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimSuffix(u.Path, "/")
	return u, nil
}
func ValidateEndpoint(policy EndpointPolicy) error {
	if len(policy.AllowedCIDRs) > 64 {
		return failure("invalid_endpoint", "允许网段数量超过限制")
	}
	u, err := cleanHTTPS(policy.BaseURL)
	if err != nil {
		return err
	}
	for _, raw := range policy.AllowedCIDRs {
		prefix, e := netip.ParsePrefix(raw)
		if e != nil || prefix != prefix.Masked() || forbiddenAddress(prefix.Addr()) {
			return failure("invalid_endpoint", "允许网段须为规范的内网 CIDR，且不能包含本机或特殊地址")
		}
		privateRanges := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("100.64.0.0/10")}
		valid := false
		for _, private := range privateRanges {
			if private.Contains(prefix.Addr()) && prefix.Bits() >= private.Bits() {
				valid = true
			}
		}
		if !valid {
			return failure("invalid_endpoint", "额外允许网段仅用于明确登记的内网目标")
		}
	}
	if ip, e := netip.ParseAddr(u.Hostname()); e == nil && !addressAllowed(ip, policy.AllowedCIDRs) {
		return failure("endpoint_denied", "内网地址需要管理员登记允许网段")
	}
	return nil
}
func addressAllowed(ip netip.Addr, allowed []string) bool {
	ip = ip.Unmap()
	if forbiddenAddress(ip) {
		return false
	}
	private := ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
	if !private {
		return true
	}
	for _, raw := range allowed {
		prefix, err := netip.ParsePrefix(raw)
		if err == nil && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

type ipResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}
type contextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func safeDialer(host, port string, allowed []string, resolver ipResolver, dialer contextDialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		gotHost, gotPort, err := net.SplitHostPort(address)
		if err != nil || !strings.EqualFold(gotHost, host) || gotPort != port {
			return nil, failure("endpoint_denied", "连接目标超出登记范围")
		}
		ips, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 || len(ips) > 32 {
			return nil, failure("endpoint_denied", "代码源域名解析不可用")
		}
		for _, ip := range ips {
			if !addressAllowed(ip, allowed) {
				return nil, failure("endpoint_denied", "代码源解析到未获准的网络地址")
			}
		}
		// Dial literal validated IPs, never resolve the hostname a second time.
		for _, ip := range ips {
			conn, e := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if e == nil {
				return conn, nil
			}
		}
		return nil, failure("provider_unavailable", "无法连接代码源")
	}
}
func newSafeHTTP(base *url.URL, policy EndpointPolicy) *http.Client {
	port := base.Port()
	if port == "" {
		port = "443"
	}
	transport := &http.Transport{Proxy: nil, DialContext: safeDialer(base.Hostname(), port, policy.AllowedCIDRs, net.DefaultResolver, &net.Dialer{Timeout: 5 * time.Second, KeepAlive: -1}), TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: base.Hostname()}, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, DisableKeepAlives: true, DisableCompression: true, MaxConnsPerHost: 4, MaxResponseHeaderBytes: 32 << 10}
	return &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return failure("endpoint_denied", "代码源重定向不被允许")
	}}
}
func sameOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if u.Port() == "" {
			return "443"
		}
		return u.Port()
	}
	return strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b) && a.Scheme == b.Scheme
}
func (c *Client) repositoryURL(raw string) (*url.URL, error) {
	u, err := cleanHTTPS(raw)
	if err != nil {
		return nil, failure("invalid_repository", "仓库须为已登记端点下的 HTTPS 地址")
	}
	if !sameOrigin(u, c.base) || u.Path == c.base.Path || !strings.HasPrefix(u.Path, strings.TrimSuffix(c.base.Path, "/")+"/") {
		return nil, failure("invalid_repository", "仓库地址超出登记端点范围")
	}
	return u, nil
}
