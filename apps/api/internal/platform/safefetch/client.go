package safefetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	DefaultTimeout      = 10 * time.Second
	DefaultMaxBodyBytes = 2 * 1024 * 1024 // 2 MiB
	DefaultMaxRedirects = 5
	maxAllowedRedirects = 5
	maxAllowedBodyBytes = 20 * 1024 * 1024 // 20 MiB
	defaultUserAgent    = "Kedavra-Scanner/1.0"
)

var (
	ErrInvalidConfig       = errors.New("safefetch invalid configuration")
	ErrInvalidURL          = errors.New("safefetch invalid or disallowed URL")
	ErrBlockedTarget       = errors.New("safefetch target blocked by SSRF guard")
	ErrDisallowedPort      = errors.New("safefetch port not allowed")
	ErrTooManyRedirects    = errors.New("safefetch too many redirects")
	ErrResponseTooLarge    = errors.New("safefetch response body exceeds limit")
	ErrCrossOriginRedirect = errors.New("safefetch cross-origin redirect blocked")
)

type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Config controls SSRF protections and resource limits for Client.
type Config struct {
	Timeout         time.Duration
	MaxBodyBytes    int64
	MaxRedirects    int // 0 disables redirects (fail-closed); use DefaultMaxRedirects (5) for normal scans.
	AllowLabTargets bool
	LabAllowedHosts []string
	Environment     string
	UserAgent       string
	Resolver        Resolver       // Optional override for deterministic unit tests.
	TLSRootCAs      *x509.CertPool // Optional test/lab CA pool; honored ONLY when AllowLabTargets && IsLabEnvironment.
}

// Response is the bounded result returned by Client.Do / Client.Get.
type Response struct {
	StatusCode    int
	Headers       http.Header
	Body          []byte
	FinalURL      string
	RemoteIP      string
	RedirectCount int
	TLS           *tls.ConnectionState
}

// Client is an SSRF-guarded HTTP client that validates URL, scheme, port,
// redirect hops, and resolved IP addresses right at connection time.
type Client struct {
	httpClient   *http.Client
	maxBodyBytes int64
	maxRedirects int
	allowLab     bool
	labHosts     map[string]struct{}
	labHostPorts map[string]struct{}
	resolver     Resolver
	userAgent    string
}

type remoteIPContextKey struct{}
type redirectPolicyContextKey struct{}

// RedirectPolicy constrains redirect hops for a single safefetch request.
type RedirectPolicy struct {
	SameOriginOnly bool
	AllowedPath    string // If non-empty, every redirect hop must keep this exact EscapedPath without query/fragment.
	NoFollow       bool   // If true, return 3xx responses immediately without following any redirect hop.
}

// WithRedirectPolicy returns a derived context that enforces policy on every redirect hop.
func WithRedirectPolicy(ctx context.Context, policy RedirectPolicy) context.Context {
	return context.WithValue(ctx, redirectPolicyContextKey{}, policy)
}

type authHeaderContextKey struct{}

type authHeader struct {
	name        string
	value       string
	boundOrigin string
}

// canonicalOriginURL returns lowercase scheme://host[:non-default-port].
func canonicalOriginURL(u *url.URL) string {
	if u == nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

// WithSameOriginAuthHeader attaches a single authenticated header ONLY when the
// actual request URL uses HTTPS and matches boundOrigin. Redirects leaving origin strip it.
func WithSameOriginAuthHeader(ctx context.Context, name, value, boundOrigin string) context.Context {
	if strings.TrimSpace(name) == "" || value == "" {
		return ctx
	}
	normOrigin := ""
	if parsed, err := url.Parse(strings.TrimSpace(boundOrigin)); err == nil {
		normOrigin = canonicalOriginURL(parsed)
	}
	return context.WithValue(ctx, authHeaderContextKey{}, authHeader{
		name:        strings.TrimSpace(name),
		value:       value,
		boundOrigin: normOrigin,
	})
}

type remoteIPHolder struct {
	ip string
}

// IsLabEnvironment returns true only for explicitly supported non-production lab environments.
func IsLabEnvironment(env string) bool {
	switch strings.ToLower(strings.TrimSpace(env)) {
	case "lab", "development", "test":
		return true
	default:
		return false
	}
}

// ValidateLabHosts verifies that each lab allowlist entry is an exact host or host:port
// without wildcards, schemes, paths, or whitespace.
func ValidateLabHosts(entries []string) (hosts map[string]struct{}, hostPorts map[string]struct{}, err error) {
	hosts = make(map[string]struct{})
	hostPorts = make(map[string]struct{})
	for _, raw := range entries {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if entry == "" {
			continue
		}
		if strings.ContainsAny(entry, "* /\\?#@") || strings.Contains(entry, "://") {
			return nil, nil, fmt.Errorf("%w: invalid LAB_ALLOWED_HOSTS entry %q", ErrInvalidConfig, raw)
		}
		if host, portStr, splitErr := net.SplitHostPort(entry); splitErr == nil {
			port, pErr := strconv.Atoi(portStr)
			if pErr != nil || port < 1 || port > 65535 || host == "" {
				return nil, nil, fmt.Errorf("%w: invalid host:port in LAB_ALLOWED_HOSTS %q", ErrInvalidConfig, raw)
			}
			normalizedHost := normalizeHost(host)
			if normalizedHost == "" {
				return nil, nil, fmt.Errorf("%w: empty host in LAB_ALLOWED_HOSTS %q", ErrInvalidConfig, raw)
			}
			hostPorts[net.JoinHostPort(normalizedHost, strconv.Itoa(port))] = struct{}{}
			continue
		}
		// Reject bare IPv6 with extra colons that wasn't bracketed as [ip]:port unless it parses cleanly as an IP.
		if strings.Contains(entry, ":") {
			if addr, parseErr := netip.ParseAddr(entry); parseErr != nil {
				return nil, nil, fmt.Errorf("%w: invalid LAB_ALLOWED_HOSTS entry %q", ErrInvalidConfig, raw)
			} else {
				hosts[addr.String()] = struct{}{}
				continue
			}
		}
		normalizedHost := normalizeHost(entry)
		if normalizedHost == "" {
			return nil, nil, fmt.Errorf("%w: invalid LAB_ALLOWED_HOSTS entry %q", ErrInvalidConfig, raw)
		}
		hosts[normalizedHost] = struct{}{}
	}
	return hosts, hostPorts, nil
}

// NewClient constructs a validated SSRF-safe Client. It never uses http.DefaultClient.
func NewClient(cfg Config) (*Client, error) {
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Timeout < 0 {
		return nil, fmt.Errorf("%w: timeout must be positive", ErrInvalidConfig)
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.MaxBodyBytes < 1 || cfg.MaxBodyBytes > maxAllowedBodyBytes {
		return nil, fmt.Errorf("%w: max body bytes must be between 1 and %d", ErrInvalidConfig, maxAllowedBodyBytes)
	}
	if cfg.MaxRedirects < 0 || cfg.MaxRedirects > maxAllowedRedirects {
		return nil, fmt.Errorf("%w: max redirects must be between 0 and %d", ErrInvalidConfig, maxAllowedRedirects)
	}

	var labHosts, labHostPorts map[string]struct{}
	if cfg.AllowLabTargets {
		if !IsLabEnvironment(cfg.Environment) {
			return nil, fmt.Errorf("%w: ALLOW_LAB_TARGETS only allowed in lab, development, or test environment", ErrInvalidConfig)
		}
		var err error
		labHosts, labHostPorts, err = ValidateLabHosts(cfg.LabAllowedHosts)
		if err != nil {
			return nil, err
		}
		if len(labHosts) == 0 && len(labHostPorts) == 0 {
			return nil, fmt.Errorf("%w: LAB_ALLOWED_HOSTS must not be empty when ALLOW_LAB_TARGETS=true", ErrInvalidConfig)
		}
	}

	resolver := cfg.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = defaultUserAgent
	}

	c := &Client{
		maxBodyBytes: cfg.MaxBodyBytes,
		maxRedirects: cfg.MaxRedirects,
		allowLab:     cfg.AllowLabTargets,
		labHosts:     labHosts,
		labHostPorts: labHostPorts,
		resolver:     resolver,
		userAgent:    ua,
	}

	dialTimeout := min(5*time.Second, cfg.Timeout)
	transport := &http.Transport{
		Proxy:                 nil, // Never allow HTTP(S)_PROXY env vars to bypass SSRF checks.
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: cfg.Timeout,
		ExpectContinueTimeout: time.Second,
		DialContext:           c.dialContext(dialTimeout),
		TLSClientConfig: func() *tls.Config {
			tc := &tls.Config{MinVersion: tls.VersionTLS12}
			if cfg.TLSRootCAs != nil && cfg.AllowLabTargets && IsLabEnvironment(cfg.Environment) {
				tc.RootCAs = cfg.TLSRootCAs
			}
			return tc
		}(),
	}

	c.httpClient = &http.Client{
		Transport:     transport,
		Timeout:       cfg.Timeout,
		CheckRedirect: c.checkRedirect,
	}
	return c, nil
}

// ValidateURL parses and checks URL syntax, scheme, credentials, host encoding, and port allowlist.
func (c *Client) ValidateURL(rawURL string) (*url.URL, string, int, error) {
	if strings.TrimSpace(rawURL) == "" || strings.ContainsAny(rawURL, "\r\n\t ") {
		return nil, "", 0, fmt.Errorf("%w: empty or whitespace URL", ErrInvalidURL)
	}
	parsed, err := url.ParseRequestURI(rawURL)
	if err != nil || parsed.Opaque != "" {
		return nil, "", 0, fmt.Errorf("%w: malformed URL", ErrInvalidURL)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, "", 0, fmt.Errorf("%w: unsupported scheme %q", ErrInvalidURL, parsed.Scheme)
	}
	if parsed.User != nil {
		return nil, "", 0, fmt.Errorf("%w: credentials in URL are disallowed", ErrInvalidURL)
	}
	host := normalizeHost(parsed.Hostname())
	if host == "" {
		return nil, "", 0, fmt.Errorf("%w: missing hostname", ErrInvalidURL)
	}
	if isAmbiguousIPv4Literal(host) {
		return nil, "", 0, fmt.Errorf("%w: ambiguous IPv4 literal %q", ErrBlockedTarget, host)
	}

	port, err := effectivePort(scheme, parsed.Port())
	if err != nil {
		return nil, "", 0, err
	}
	if !c.isAllowedPort(host, port) {
		return nil, "", 0, fmt.Errorf("%w: %d", ErrDisallowedPort, port)
	}
	return parsed, host, port, nil
}

// Get sends a bounded GET request to rawURL.
func (c *Client) Get(ctx context.Context, rawURL string) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}
	return c.Do(ctx, req)
}

// Do executes req through the SSRF-guarded transport with strict body size and redirect limits.
func (c *Client) Do(ctx context.Context, req *http.Request) (*Response, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("%w: nil request", ErrInvalidURL)
	}
	parsed, _, _, err := c.ValidateURL(req.URL.String())
	if err != nil {
		return nil, err
	}

	holder := &remoteIPHolder{}
	reqCtx := context.WithValue(ctx, remoteIPContextKey{}, holder)
	policy, _ := ctx.Value(redirectPolicyContextKey{}).(RedirectPolicy)
	var cancel context.CancelFunc
	if policy.NoFollow && c.httpClient.Timeout > 0 {
		reqCtx, cancel = context.WithTimeout(reqCtx, c.httpClient.Timeout)
		defer cancel()
	}
	clone := req.Clone(reqCtx)
	clone.URL = parsed
	if clone.Header == nil {
		clone.Header = make(http.Header)
	}
	if clone.Header.Get("User-Agent") == "" {
		clone.Header.Set("User-Agent", c.userAgent)
	}
	if ah, ok := ctx.Value(authHeaderContextKey{}).(authHeader); ok && ah.name != "" && ah.value != "" {
		reqOrigin := canonicalOriginURL(parsed)
		if ah.boundOrigin == "" || !strings.EqualFold(parsed.Scheme, "https") || reqOrigin != ah.boundOrigin {
			return nil, fmt.Errorf("%w: grey-box auth origin mismatch", ErrBlockedTarget)
		}
		clone.Header.Set(ah.name, ah.value)
	}

	var resp *http.Response
	if policy.NoFollow {
		// Bypass http.Client redirect handling so even malformed 3xx Location headers
		// are returned without issuing any follow-up request, while keeping our SSRF transport.
		resp, err = c.httpClient.Transport.RoundTrip(clone)
	} else {
		resp, err = c.httpClient.Do(clone)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	limited := io.LimitReader(resp.Body, c.maxBodyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}
	if int64(len(body)) > c.maxBodyBytes {
		return nil, fmt.Errorf("%w: limit %d bytes", ErrResponseTooLarge, c.maxBodyBytes)
	}

	redirects := 0
	if resp.Request != nil && resp.Request.Response != nil {
		for r := resp.Request.Response; r != nil; r = r.Request.Response {
			redirects++
		}
	}

	return &Response{
		StatusCode:    resp.StatusCode,
		Headers:       resp.Header.Clone(),
		Body:          body,
		FinalURL:      resp.Request.URL.String(),
		RemoteIP:      holder.ip,
		RedirectCount: redirects,
		TLS:           resp.TLS,
	}, nil
}

func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if policy, ok := req.Context().Value(redirectPolicyContextKey{}).(RedirectPolicy); ok && policy.NoFollow {
		return http.ErrUseLastResponse
	}
	if len(via) > c.maxRedirects {
		return fmt.Errorf("%w: max %d", ErrTooManyRedirects, c.maxRedirects)
	}
	if _, _, _, err := c.ValidateURL(req.URL.String()); err != nil {
		return err
	}
	if len(via) > 0 {
		origin := via[0].URL
		if policy, ok := req.Context().Value(redirectPolicyContextKey{}).(RedirectPolicy); ok {
			if policy.SameOriginOnly && !sameOrigin(origin, req.URL) {
				return fmt.Errorf("%w: %s://%s", ErrCrossOriginRedirect, req.URL.Scheme, req.URL.Host)
			}
			if policy.AllowedPath != "" && (req.URL.EscapedPath() != policy.AllowedPath || req.URL.RawQuery != "" || req.URL.Fragment != "") {
				return fmt.Errorf("%w: redirect path %q does not match required %q", ErrBlockedTarget, req.URL.EscapedPath(), policy.AllowedPath)
			}
		}
		leftOrigin := !sameOrigin(origin, req.URL)
		for _, hop := range via[1:] {
			if !sameOrigin(origin, hop.URL) {
				leftOrigin = true
				break
			}
		}
		if leftOrigin {
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			req.Header.Del("Proxy-Authorization")
			if ah, ok := req.Context().Value(authHeaderContextKey{}).(authHeader); ok && ah.name != "" {
				req.Header.Del(ah.name)
			}
		}
	}
	return nil
}

func (c *Client) dialContext(dialTimeout time.Duration) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		rawHost, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid address %q", ErrBlockedTarget, address)
		}
		host := normalizeHost(rawHost)
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("%w: invalid port %q", ErrDisallowedPort, portStr)
		}
		if !c.isAllowedPort(host, port) {
			return nil, fmt.Errorf("%w: %d", ErrDisallowedPort, port)
		}
		if isAmbiguousIPv4Literal(host) {
			return nil, fmt.Errorf("%w: ambiguous IPv4 literal %q", ErrBlockedTarget, host)
		}

		isLabTarget := c.isLabHostMatch(host, port)

		var addrs []netip.Addr
		if literal, parseErr := netip.ParseAddr(host); parseErr == nil {
			addrs = []netip.Addr{literal}
		} else {
			addrs, err = c.resolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(addrs) == 0 {
				return nil, fmt.Errorf("%w: DNS lookup failed for %q", ErrBlockedTarget, host)
			}
		}

		// Validate every resolved IP before dialing any of them (fail closed).
		for _, addr := range addrs {
			if err := c.checkAddr(addr, isLabTarget); err != nil {
				return nil, err
			}
		}

		dialer := &net.Dialer{
			Timeout: dialTimeout,
			Control: c.dialControl(isLabTarget),
		}

		var lastErr error
		for _, addr := range addrs {
			pinned := net.JoinHostPort(addr.Unmap().String(), portStr)
			conn, dialErr := dialer.DialContext(ctx, network, pinned)
			if dialErr == nil {
				if holder, ok := ctx.Value(remoteIPContextKey{}).(*remoteIPHolder); ok && holder != nil {
					holder.ip = addr.Unmap().String()
				}
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

func (c *Client) dialControl(isLabTarget bool) func(network, address string, _ syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		addr, err := parseControlAddr(address)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBlockedTarget, err)
		}
		return c.checkAddr(addr, isLabTarget)
	}
}

func (c *Client) checkAddr(addr netip.Addr, isLabTarget bool) error {
	if isLabTarget {
		if !isAllowedLabIP(addr) {
			return fmt.Errorf("%w: lab IP %s disallowed", ErrBlockedTarget, addr)
		}
		return nil
	}
	if IsBlockedIP(addr) {
		return fmt.Errorf("%w: IP %s disallowed", ErrBlockedTarget, addr)
	}
	return nil
}

func (c *Client) isLabHostMatch(host string, port int) bool {
	if !c.allowLab {
		return false
	}
	if _, ok := c.labHostPorts[net.JoinHostPort(host, strconv.Itoa(port))]; ok {
		return true
	}
	_, ok := c.labHosts[host]
	return ok
}

func (c *Client) isAllowedPort(host string, port int) bool {
	if port == 80 || port == 443 {
		return true
	}
	return c.isLabHostMatch(host, port)
}

func effectivePort(scheme, portStr string) (int, error) {
	if portStr == "" {
		if scheme == "https" {
			return 443, nil
		}
		return 80, nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("%w: %q", ErrDisallowedPort, portStr)
	}
	return port, nil
}

func normalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().String()
	}
	return h
}

// SameOrigin reports whether a and b share the same HTTP scheme, host (without dial normalization), and effective port.
func SameOrigin(a, b *url.URL) bool {
	return sameOrigin(a, b)
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	sa, sb := strings.ToLower(a.Scheme), strings.ToLower(b.Scheme)
	if sa != sb {
		return false
	}
	ha, hb := normalizeOriginHost(a.Hostname()), normalizeOriginHost(b.Hostname())
	if ha == "" || hb == "" || ha != hb {
		return false
	}
	pa, errA := effectivePort(sa, a.Port())
	pb, errB := effectivePort(sb, b.Port())
	return errA == nil && errB == nil && pa == pb
}

// normalizeOriginHost compares HTTP origins without dial-layer transforms
// (does NOT unmap ::ffff:0:0/96 or strip trailing DNS dots).
func normalizeOriginHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.String()
	}
	return h
}
