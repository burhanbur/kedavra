package safefetch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type staticResolver struct {
	addrs []netip.Addr
	err   error
	calls int
}

func (r *staticResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	r.calls++
	if r.err != nil {
		return nil, r.err
	}
	return r.addrs, nil
}

func TestIsBlockedIP(t *testing.T) {
	tests := []struct {
		ip      string
		blocked bool
	}{
		// Blocked IPv4 CIDRs
		{"0.0.0.0", true},
		{"0.1.2.3", true},
		{"10.0.0.1", true},
		{"10.255.255.254", true},
		{"100.64.0.1", true},
		{"100.127.255.254", true},
		{"127.0.0.1", true},
		{"127.255.255.254", true},
		{"169.254.169.254", true},
		{"172.16.0.1", true},
		{"172.31.255.254", true},
		{"192.0.0.1", true},
		{"192.0.2.1", true},
		{"192.168.1.10", true},
		{"198.18.0.1", true},
		{"198.51.100.1", true},
		{"203.0.113.10", true},
		{"224.0.0.1", true},
		{"240.0.0.1", true},
		{"255.255.255.255", true},
		// Blocked IPv6 & IPv4-mapped IPv6
		{"::", true},
		{"::1", true},
		{"::ffff:127.0.0.1", true},
		{"::ffff:169.254.169.254", true},
		{"::ffff:10.0.0.5", true},
		{"::ffff:192.168.0.1", true},
		{"64:ff9b::127.0.0.1", true},
		{"100::1", true},
		{"2001:db8::1", true},
		{"fc00::1", true},
		{"fd12:3456::1", true},
		{"fe80::1", true},
		{"fe80::1%eth0", true},
		{"ff02::1", true},
		// Allowed public IPs (including IPv4-mapped public IPv4)
		{"1.1.1.1", false},
		{"8.8.8.8", false},
		{"93.184.216.34", false},
		{"::ffff:8.8.8.8", false},
		{"2606:2800:220:1:248:1893:25c8:1946", false},
	}

	for _, tc := range tests {
		t.Run(tc.ip, func(t *testing.T) {
			addr, err := netip.ParseAddr(tc.ip)
			if err != nil {
				t.Fatalf("ParseAddr(%q) failed: %v", tc.ip, err)
			}
			if got := IsBlockedIP(addr); got != tc.blocked {
				t.Fatalf("IsBlockedIP(%s) = %v, want %v", tc.ip, got, tc.blocked)
			}
		})
	}
}

func TestNewClientConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{name: "default safe", cfg: Config{}, wantErr: false},
		{name: "negative timeout", cfg: Config{Timeout: -time.Second}, wantErr: true},
		{name: "max body too large", cfg: Config{MaxBodyBytes: maxAllowedBodyBytes + 1}, wantErr: true},
		{name: "redirects zero allowed", cfg: Config{MaxRedirects: 0}, wantErr: false},
		{name: "redirects 5 allowed", cfg: Config{MaxRedirects: 5}, wantErr: false},
		{name: "redirects 6 rejected", cfg: Config{MaxRedirects: 6}, wantErr: true},
		{name: "redirects 11 rejected", cfg: Config{MaxRedirects: 11}, wantErr: true},
		{name: "lab enabled in staging", cfg: Config{AllowLabTargets: true, LabAllowedHosts: []string{"127.0.0.1:8090"}, Environment: "staging"}, wantErr: true},
		{name: "lab enabled with empty env", cfg: Config{AllowLabTargets: true, LabAllowedHosts: []string{"127.0.0.1:8090"}, Environment: ""}, wantErr: true},
		{name: "lab enabled with unknown env", cfg: Config{AllowLabTargets: true, LabAllowedHosts: []string{"127.0.0.1:8090"}, Environment: "qa"}, wantErr: true},
		{name: "lab enabled in lab env", cfg: Config{AllowLabTargets: true, LabAllowedHosts: []string{"127.0.0.1:8090"}, Environment: "lab"}, wantErr: false},
		{name: "lab enabled in test env", cfg: Config{AllowLabTargets: true, LabAllowedHosts: []string{"127.0.0.1:8090"}, Environment: "test"}, wantErr: false},
		{name: "lab enabled in production", cfg: Config{AllowLabTargets: true, LabAllowedHosts: []string{"127.0.0.1:8090"}, Environment: "production"}, wantErr: true},
		{name: "lab enabled empty allowlist", cfg: Config{AllowLabTargets: true, Environment: "development"}, wantErr: true},
		{name: "lab wildcard rejected", cfg: Config{AllowLabTargets: true, LabAllowedHosts: []string{"*.local"}, Environment: "development"}, wantErr: true},
		{name: "lab scheme rejected", cfg: Config{AllowLabTargets: true, LabAllowedHosts: []string{"http://127.0.0.1:8090"}, Environment: "development"}, wantErr: true},
		{name: "lab valid exact host:port", cfg: Config{AllowLabTargets: true, LabAllowedHosts: []string{"127.0.0.1:8090", "lab-target"}, Environment: "development"}, wantErr: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewClient(tc.cfg)
			if (err != nil) != tc.wantErr {
				t.Fatalf("NewClient() error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr && !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig, got %v", err)
			}
		})
	}
}

func TestValidateURLRejectsBypasses(t *testing.T) {
	client, err := NewClient(Config{})
	if err != nil {
		t.Fatal(err)
	}
	badURLs := []string{
		"",
		"/relative",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
		"ftp://example.com/file",
		"javascript:alert(1)",
		"http://user:pass@example.com/",
		"http://example.com@127.0.0.1/",
		"http://example.com:8080/",
		"http://0177.0.0.1/",
		"http://0x7f000001/",
		"http://2130706433/",
		"http://127.1/",
		"http://0x7f.0.0.1/",
		"http://example.com/\r\nX-Injected: 1",
	}
	for _, raw := range badURLs {
		t.Run(raw, func(t *testing.T) {
			if _, _, _, err := client.ValidateURL(raw); err == nil {
				t.Fatalf("ValidateURL(%q) unexpectedly succeeded", raw)
			}
		})
	}
	// Standard ports allowed
	for _, good := range []string{"http://example.com/", "https://example.com:443/path", "http://example.com:80/"} {
		if _, _, _, err := client.ValidateURL(good); err != nil {
			t.Fatalf("ValidateURL(%q) failed: %v", good, err)
		}
	}
}

func TestDialContextBlocksDNSRebindingAndPrivateIPs(t *testing.T) {
	for _, badIP := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.2", "::1", "::ffff:127.0.0.1"} {
		t.Run(badIP, func(t *testing.T) {
			res := &staticResolver{addrs: []netip.Addr{netip.MustParseAddr(badIP)}}
			client, err := NewClient(Config{Resolver: res})
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Get(context.Background(), "http://evil.example/")
			if !errors.Is(err, ErrBlockedTarget) {
				t.Fatalf("expected ErrBlockedTarget for %s, got %v", badIP, err)
			}
			if res.calls == 0 {
				t.Fatal("expected resolver to be called")
			}
		})
	}

	// Mixed public + private answer must fail closed!
	res := &staticResolver{addrs: []netip.Addr{
		netip.MustParseAddr("93.184.216.34"),
		netip.MustParseAddr("127.0.0.1"),
	}}
	client, err := NewClient(Config{Resolver: res})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Get(context.Background(), "http://rebind.example/"); !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("expected fail-closed ErrBlockedTarget for mixed DNS result, got %v", err)
	}

	// Direct Control callback check (kernel-boundary guard)
	ctrl := client.dialControl(false)
	if err := ctrl("tcp4", "127.0.0.1:80", nil); !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("dialControl must block loopback, got %v", err)
	}
	if err := ctrl("tcp4", "169.254.169.254:80", nil); !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("dialControl must block metadata, got %v", err)
	}
	if err := ctrl("tcp6", "[::ffff:127.0.0.1]:80", nil); !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("dialControl must block ipv4-mapped loopback, got %v", err)
	}
	// Even in lab mode, metadata & link-local are blocked.
	labCtrl := client.dialControl(true)
	if err := labCtrl("tcp4", "169.254.169.254:80", nil); !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("lab dialControl must block metadata, got %v", err)
	}
	if err := labCtrl("tcp4", "8.8.8.8:80", nil); !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("lab dialControl must block non-lab public IP, got %v", err)
	}
}

func TestLabAllowlistAndRedirectAndBodyLimits(t *testing.T) {
	unlisted := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("secret-unlisted"))
	}))
	defer unlisted.Close()

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte("hello-lab"))
		case "/redirect-ok":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/redirect-unlisted":
			http.Redirect(w, r, unlisted.URL, http.StatusFound)
		case "/redirect-file":
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
		case "/redirect-loop":
			n, _ := strconv.Atoi(r.URL.Query().Get("n"))
			http.Redirect(w, r, fmt.Sprintf("/redirect-loop?n=%d", n+1), http.StatusFound)
		case "/redirect-strip":
			http.Redirect(w, r, "/check-headers", http.StatusFound)
		case "/check-headers":
			if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte("stripped"))
		case "/big":
			_, _ = w.Write(bytes.Repeat([]byte("A"), 2048))
		case "/slow":
			time.Sleep(300 * time.Millisecond)
			_, _ = w.Write([]byte("too-late"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Default client blocks loopback httptest server
	defaultClient, err := NewClient(Config{MaxBodyBytes: 1024, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := defaultClient.Get(context.Background(), srv.URL+"/ok"); !errors.Is(err, ErrDisallowedPort) && !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("expected default client to block loopback httptest server, got %v", err)
	}

	_, srvPort, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	labHostPort := "127.0.0.1:" + srvPort
	labClient, err := NewClient(Config{
		AllowLabTargets: true,
		LabAllowedHosts: []string{labHostPort},
		Environment:     "test",
		MaxBodyBytes:    1024,
		MaxRedirects:    5,
		Timeout:         200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Allowed exact host:port works
	resp, err := labClient.Get(context.Background(), srv.URL+"/ok")
	if err != nil {
		t.Fatalf("lab GET /ok failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(resp.Body) != "hello-lab" || resp.RemoteIP != "127.0.0.1" {
		t.Fatalf("unexpected resp: status=%d body=%q ip=%q", resp.StatusCode, resp.Body, resp.RemoteIP)
	}

	// Different port on localhost still blocked
	if _, err := labClient.Get(context.Background(), unlisted.URL); !errors.Is(err, ErrDisallowedPort) {
		t.Fatalf("expected ErrDisallowedPort for unlisted port, got %v", err)
	}

	// Allowed redirect works
	resp, err = labClient.Get(context.Background(), srv.URL+"/redirect-ok")
	if err != nil || resp.RedirectCount != 1 || string(resp.Body) != "hello-lab" {
		t.Fatalf("redirect-ok failed: resp=%+v err=%v", resp, err)
	}

	// Redirect to unlisted port blocked
	if _, err := labClient.Get(context.Background(), srv.URL+"/redirect-unlisted"); !errors.Is(err, ErrDisallowedPort) {
		t.Fatalf("expected redirect to unlisted port blocked, got %v", err)
	}

	// Redirect to file:// blocked
	if _, err := labClient.Get(context.Background(), srv.URL+"/redirect-file"); !errors.Is(err, ErrInvalidURL) {
		t.Fatalf("expected redirect to file:// blocked, got %v", err)
	}

	// Redirect loop > 5 hops blocked
	if _, err := labClient.Get(context.Background(), srv.URL+"/redirect-loop?n=0"); !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("expected ErrTooManyRedirects, got %v", err)
	}

	// Oversized response rejected
	if _, err := labClient.Get(context.Background(), srv.URL+"/big"); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got %v", err)
	}

	// Slow response times out
	if _, err := labClient.Get(context.Background(), srv.URL+"/slow"); err == nil {
		t.Fatal("expected timeout error on slow server")
	}

	// Cross-origin redirect strips Authorization & Cookie headers
	target2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("stripped"))
	}))
	defer target2.Close()
	_, p2, _ := net.SplitHostPort(strings.TrimPrefix(target2.URL, "http://"))
	hopSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target2.URL, http.StatusFound)
	}))
	defer hopSrv.Close()
	_, p1, _ := net.SplitHostPort(strings.TrimPrefix(hopSrv.URL, "http://"))
	multiLab, err := NewClient(Config{
		AllowLabTargets: true,
		LabAllowedHosts: []string{"127.0.0.1:" + p1, "127.0.0.1:" + p2},
		Environment:     "test",
		MaxRedirects:    DefaultMaxRedirects,
		Timeout:         time.Second,
	})
	noRedirect, err2 := NewClient(Config{
		AllowLabTargets: true,
		LabAllowedHosts: []string{"127.0.0.1:" + p1, "127.0.0.1:" + p2},
		Environment:     "test",
		Timeout:         time.Second,
	})
	if err2 != nil {
		t.Fatal(err2)
	}
	if _, err := noRedirect.Get(context.Background(), hopSrv.URL); !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("expected MaxRedirects=0 to block first redirect, got %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, hopSrv.URL, nil)
	req.Header.Set("Authorization", "Bearer synthetic-secret")
	req.Header.Set("Cookie", "sid=synthetic-cookie")
	resp, err = multiLab.Do(context.Background(), req)
	if err != nil || resp.StatusCode != http.StatusOK || string(resp.Body) != "stripped" {
		t.Fatalf("expected cross-origin redirect to strip auth/cookie, resp=%+v err=%v", resp, err)
	}
}

func TestMultiHopRedirectStripsSensitiveHeadersAfterLeavingOrigin(t *testing.T) {
	var srvA, srvB, srvC *httptest.Server

	checkNoSecrets := func(name string, r *http.Request) error {
		for _, h := range []string{"Authorization", "Cookie", "Proxy-Authorization"} {
			if got := r.Header.Get(h); got != "" {
				return fmt.Errorf("%s leaked %s=%q", name, h, got)
			}
		}
		return nil
	}

	var leaked []string
	srvC = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := checkNoSecrets("C", r); err != nil {
			leaked = append(leaked, err.Error())
		}
		_, _ = w.Write([]byte("arrived-C"))
	}))
	defer srvC.Close()

	srvB = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := checkNoSecrets("B", r); err != nil {
			leaked = append(leaked, err.Error())
		}
		switch r.URL.Path {
		case "/to-c":
			http.Redirect(w, r, srvC.URL+"/final", http.StatusFound)
		case "/to-a":
			http.Redirect(w, r, srvA.URL+"/returned", http.StatusFound)
		}
	}))
	defer srvB.Close()

	srvA = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start-abc":
			http.Redirect(w, r, srvB.URL+"/to-c", http.StatusFound)
		case "/start-aba":
			http.Redirect(w, r, srvB.URL+"/to-a", http.StatusFound)
		case "/returned":
			if err := checkNoSecrets("A-returned", r); err != nil {
				leaked = append(leaked, err.Error())
			}
			_, _ = w.Write([]byte("returned-A"))
		}
	}))
	defer srvA.Close()

	hostPort := func(raw string) string {
		_, p, _ := net.SplitHostPort(strings.TrimPrefix(raw, "http://"))
		return "127.0.0.1:" + p
	}

	client, err := NewClient(Config{
		AllowLabTargets: true,
		LabAllowedHosts: []string{hostPort(srvA.URL), hostPort(srvB.URL), hostPort(srvC.URL)},
		Environment:     "test",
		MaxRedirects:    DefaultMaxRedirects,
		Timeout:         time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		url      string
		wantBody string
	}{
		{name: "A->B->C", url: srvA.URL + "/start-abc", wantBody: "arrived-C"},
		{name: "A->B->A", url: srvA.URL + "/start-aba", wantBody: "returned-A"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaked = nil
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, tc.url, nil)
			req.Header.Set("Authorization", "Bearer synthetic-auth")
			req.Header.Set("Cookie", "sid=synthetic-cookie")
			req.Header.Set("Proxy-Authorization", "Basic synthetic-proxy")
			resp, err := client.Do(context.Background(), req)
			if err != nil {
				t.Fatalf("Do(%s) error = %v", tc.url, err)
			}
			if string(resp.Body) != tc.wantBody || resp.RedirectCount != 2 {
				t.Fatalf("unexpected resp: body=%q redirects=%d", resp.Body, resp.RedirectCount)
			}
			if len(leaked) > 0 {
				t.Fatalf("sensitive headers leaked: %v", leaked)
			}
		})
	}
}

func TestSameOrigin(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want bool
	}{
		{name: "exact same", a: "http://example.com/a", b: "http://example.com/b", want: true},
		{name: "case insensitive and default http port", a: "http://EXAMPLE.COM/a", b: "http://example.com:80/b", want: true},
		{name: "default https port", a: "https://example.com/a", b: "https://example.com:443/b", want: true},
		{name: "canonical ipv6 compression", a: "http://[2001:0db8::1]:8080/a", b: "http://[2001:db8::1]:8080/b", want: true},
		{name: "ipv4 vs ipv4-mapped ipv6 must differ", a: "http://127.0.0.1:80/a", b: "http://[::ffff:127.0.0.1]:80/b", want: false},
		{name: "trailing dot must differ", a: "http://example.com/a", b: "http://example.com./b", want: false},
		{name: "scheme downgrade differs", a: "https://example.com/a", b: "http://example.com/b", want: false},
		{name: "different port differs", a: "http://example.com:80/a", b: "http://example.com:8080/b", want: false},
		{name: "different host differs", a: "http://a.example.com/a", b: "http://b.example.com/b", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ua, err := url.Parse(tc.a)
			if err != nil {
				t.Fatalf("parse a: %v", err)
			}
			ub, err := url.Parse(tc.b)
			if err != nil {
				t.Fatalf("parse b: %v", err)
			}
			if got := sameOrigin(ua, ub); got != tc.want {
				t.Fatalf("sameOrigin(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestRedirectPolicyNoFollowDoesNotDialTarget(t *testing.T) {
	var secondHit atomic.Bool
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer second.Close()

	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL+"/landing", http.StatusFound)
	}))
	defer first.Close()

	u, err := url.Parse(first.URL)
	if err != nil {
		t.Fatalf("parse first url: %v", err)
	}
	c, err := NewClient(Config{
		Timeout:         2 * time.Second,
		MaxBodyBytes:    64 * 1024,
		MaxRedirects:    3,
		AllowLabTargets: true,
		LabAllowedHosts: []string{u.Host},
		Environment:     "test",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := WithRedirectPolicy(context.Background(), RedirectPolicy{NoFollow: true})
	resp, err := c.Get(ctx, first.URL+"/")
	if err != nil {
		t.Fatalf("expected 302 response with NoFollow, got err=%v", err)
	}
	if resp.StatusCode != http.StatusFound || resp.Headers.Get("Location") != second.URL+"/landing" {
		t.Fatalf("unexpected 302 response: status=%d location=%q", resp.StatusCode, resp.Headers.Get("Location"))
	}
	if secondHit.Load() {
		t.Fatal("NoFollow must not request the redirect target")
	}
}

func TestRedirectPolicyNoFollowMalformedLocationAndSSRFGuard(t *testing.T) {
	var followUpHit atomic.Bool
	badLoc := "http://bad%ZZSYNTHETIC_BAD_LOC"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			w.Header().Set("Location", badLoc)
			w.WriteHeader(http.StatusFound)
			return
		}
		followUpHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse srv url: %v", err)
	}
	c, err := NewClient(Config{
		Timeout:         2 * time.Second,
		MaxBodyBytes:    64 * 1024,
		MaxRedirects:    3,
		AllowLabTargets: true,
		LabAllowedHosts: []string{u.Host},
		Environment:     "test",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := WithRedirectPolicy(context.Background(), RedirectPolicy{SameOriginOnly: true, NoFollow: true})
	resp, err := c.Get(ctx, srv.URL+"/start")
	if err != nil {
		t.Fatalf("expected 302 with malformed Location returned via NoFollow, got err=%v", err)
	}
	if resp.StatusCode != http.StatusFound || resp.Headers.Get("Location") != badLoc {
		t.Fatalf("unexpected response: status=%d location=%q", resp.StatusCode, resp.Headers.Get("Location"))
	}
	if followUpHit.Load() {
		t.Fatal("NoFollow must not issue any follow-up request")
	}
	if _, err := c.Get(ctx, "http://169.254.169.254/latest/meta-data/"); !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("expected SSRF block even with NoFollow, got err=%v", err)
	}
}
