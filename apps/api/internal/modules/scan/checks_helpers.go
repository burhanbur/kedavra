package scan

import (
	"context"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"golang.org/x/net/html"
)

type requestDoer interface {
	Do(ctx context.Context, req *http.Request) (*safefetch.Response, error)
}

var envKeyPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// DefaultSafeChecks returns all non-invasive Black-Box OWASP Top 10:2025 checks
// wired into the Kedavra worker.
func DefaultSafeChecks() []ScannerCheck {
	return []ScannerCheck{
		ReachabilityCheck{},
		TLSCertCheck{},
		MixedContentCheck{},
		SecurityHeadersCheck{},
		CookieFlagsCheck{},
		CORSPolicyCheck{},
		ExposedPathsCheck{},
		DirectoryListingCheck{},
		SRIIntegrityCheck{},
		VerboseErrorsCheck{},
	}
}

func strPtr(s string) *string { return &s }

func marshalJSON(v any) json.RawMessage {
	data, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return json.RawMessage(data)
}

func safeFetchSameOrigin(ctx context.Context, client HTTPFetcher, targetURL string, requiredPath string) (*safefetch.Response, error) {
	fetchCtx := safefetch.WithRedirectPolicy(ctx, safefetch.RedirectPolicy{
		SameOriginOnly: true,
		AllowedPath:    requiredPath,
	})
	resp, err := client.Get(fetchCtx, targetURL)
	if err != nil {
		return nil, err
	}
	expected, err := url.ParseRequestURI(targetURL)
	if err != nil {
		return nil, safefetch.ErrInvalidURL
	}
	finalParsed, err := url.ParseRequestURI(resp.FinalURL)
	if err != nil || !safefetch.SameOrigin(expected, finalParsed) {
		return nil, safefetch.ErrCrossOriginRedirect
	}
	if requiredPath != "" && (finalParsed.EscapedPath() != requiredPath || finalParsed.RawQuery != "" || finalParsed.Fragment != "") {
		return nil, safefetch.ErrBlockedTarget
	}
	return resp, nil
}

func safeDoWithOriginHeader(ctx context.Context, client HTTPFetcher, targetURL, origin string) (*safefetch.Response, error) {
	fetchCtx := safefetch.WithRedirectPolicy(ctx, safefetch.RedirectPolicy{
		SameOriginOnly: true,
	})
	var (
		resp *safefetch.Response
		err  error
	)
	if doer, ok := client.(requestDoer); ok {
		req, reqErr := http.NewRequestWithContext(fetchCtx, http.MethodGet, targetURL, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Origin", origin)
		resp, err = doer.Do(fetchCtx, req)
	} else {
		resp, err = client.Get(fetchCtx, targetURL)
	}
	if err != nil {
		return nil, err
	}
	expected, err := url.ParseRequestURI(targetURL)
	if err != nil {
		return nil, safefetch.ErrInvalidURL
	}
	finalParsed, err := url.ParseRequestURI(resp.FinalURL)
	if err != nil || !safefetch.SameOrigin(expected, finalParsed) {
		return nil, safefetch.ErrCrossOriginRedirect
	}
	return resp, nil
}

func originURL(rawURL string) (string, error) {
	parsed, err := url.ParseRequestURI(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", safefetch.ErrInvalidURL
	}
	return strings.ToLower(parsed.Scheme) + "://" + parsed.Host, nil
}

// extractEnvKeys extracts only uppercase variable names from a dotenv-like body,
// discarding every value after '=' so secrets never reach logs or the database.
func extractEnvKeys(body []byte) []string {
	seen := make(map[string]struct{})
	for _, line := range strings.Split(string(body), "\n") {
		trimmed := strings.TrimSpace(strings.TrimPrefix(line, "\uFEFF"))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		trimmed = strings.TrimPrefix(trimmed, "export ")
		eq := strings.IndexByte(trimmed, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:eq])
		if envKeyPattern.MatchString(key) {
			seen[key] = struct{}{}
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > 30 {
		keys = keys[:30]
	}
	return keys
}

func redactCookieName(rawSetCookie string) string {
	semi := strings.SplitN(rawSetCookie, ";", 2)[0]
	name := strings.TrimSpace(strings.SplitN(semi, "=", 2)[0])
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}

// redactResourceOrigin returns only "scheme://host[:port]" for valid HTTP(S) URLs,
// discarding userinfo, paths, queries, and fragments. Unparseable or non-HTTP(S) URLs return "".
func redactResourceOrigin(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	return scheme + "://" + strings.ToLower(parsed.Host)
}

// classifyBackupContentType maps raw Content-Type headers to a closed safe category.
func classifyBackupContentType(raw string) string {
	mediaType, _, err := mime.ParseMediaType(strings.TrimSpace(raw))
	if err != nil {
		mediaType = strings.ToLower(strings.TrimSpace(strings.SplitN(raw, ";", 2)[0]))
	} else {
		mediaType = strings.ToLower(mediaType)
	}
	switch {
	case mediaType == "application/zip" || mediaType == "application/x-zip-compressed" || mediaType == "application/gzip" || mediaType == "application/x-tar":
		return "archive"
	case mediaType == "application/sql" || mediaType == "text/x-sql":
		return "sql"
	case mediaType == "application/octet-stream":
		return "binary"
	default:
		return "other"
	}
}

func getAttr(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if a.Namespace == "" && strings.EqualFold(a.Key, key) {
			return a.Val, true
		}
	}
	return "", false
}

func walkHTML(node *html.Node, fn func(*html.Node)) {
	fn(node)
	for c := node.FirstChild; c != nil; c = c.NextSibling {
		walkHTML(c, fn)
	}
}
