package verification

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

const tokenPrefix = "kedavra-verify-"

// HTTPFetcher abstracts safefetch.Client for deterministic unit testing.
type HTTPFetcher interface {
	Get(ctx context.Context, rawURL string) (*safefetch.Response, error)
}

// TXTResolver abstracts DNS TXT lookups for deterministic unit testing.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

type netTXTResolver struct{}

func (netTXTResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

// GenerateChallengeToken returns a cryptographically random token and its SHA-256 hex digest.
func GenerateChallengeToken() (rawToken string, tokenHash string, err error) {
	var buf [24]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", "", fmt.Errorf("generate verification token: %w", err)
	}
	rawToken = tokenPrefix + hex.EncodeToString(buf[:])
	tokenHash = HashToken(rawToken)
	return rawToken, tokenHash, nil
}

// HashToken returns the lowercase SHA-256 hex digest of a trimmed verification token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

func matchesTokenHash(candidate, expectedHash string) bool {
	trimmed := strings.TrimSpace(strings.TrimPrefix(candidate, "\uFEFF"))
	if !strings.HasPrefix(trimmed, tokenPrefix) || len(expectedHash) != 64 {
		return false
	}
	actual := HashToken(trimmed)
	return subtle.ConstantTimeCompare([]byte(actual), []byte(expectedHash)) == 1
}

type Verifier struct {
	httpClient HTTPFetcher
	resolver   TXTResolver
}

func NewVerifier(httpClient HTTPFetcher, resolver TXTResolver) *Verifier {
	if resolver == nil {
		resolver = netTXTResolver{}
	}
	return &Verifier{
		httpClient: httpClient,
		resolver:   resolver,
	}
}

// Check executes the ownership check for a single challenge method.
// Returned error messages are curated, client-safe Indonesian strings.
func (v *Verifier) Check(ctx context.Context, asset AssetSnapshot, method, expectedHash string) (bool, string) {
	switch method {
	case MethodDNSTXT:
		return v.checkDNSTXT(ctx, asset.Hostname, expectedHash)
	case MethodHTTPWellKnown:
		return v.checkWellKnown(ctx, asset.BaseURL, expectedHash)
	case MethodMetaTag:
		return v.checkMetaTag(ctx, asset.BaseURL, expectedHash)
	default:
		return false, "Metode verifikasi tidak didukung."
	}
}

func (v *Verifier) checkDNSTXT(ctx context.Context, hostname, expectedHash string) (bool, string) {
	if _, err := netip.ParseAddr(hostname); err == nil {
		return false, "Metode DNS TXT hanya tersedia untuk nama domain, bukan alamat IP. Gunakan File .well-known atau Meta Tag."
	}
	recordName := DNSTXTPrefix + hostname
	records, err := v.resolver.LookupTXT(ctx, recordName)
	if err != nil {
		return false, fmt.Sprintf("Record TXT pada %s belum ditemukan atau gagal diperiksa. Pastikan record sudah dipropagasi lalu coba lagi.", recordName)
	}
	for _, rec := range records {
		if matchesTokenHash(rec, expectedHash) {
			return true, ""
		}
	}
	return false, fmt.Sprintf("Record TXT pada %s ditemukan, tetapi nilainya tidak cocok dengan token verifikasi aktif.", recordName)
}

func (v *Verifier) checkWellKnown(ctx context.Context, baseURL, expectedHash string) (bool, string) {
	if v.httpClient == nil {
		return false, "Layanan pemeriksaan HTTP belum tersedia."
	}
	fileURL, err := wellKnownURL(baseURL)
	if err != nil {
		return false, "URL website tidak valid untuk pemeriksaan file verifikasi."
	}
	expectedParsed, err := url.ParseRequestURI(fileURL)
	if err != nil {
		return false, "URL website tidak valid untuk pemeriksaan file verifikasi."
	}
	fetchCtx := safefetch.WithRedirectPolicy(ctx, safefetch.RedirectPolicy{
		SameOriginOnly: true,
		AllowedPath:    WellKnownPath,
	})
	resp, err := v.httpClient.Get(fetchCtx, fileURL)
	if err != nil {
		return false, mapSafeFetchError(err, "file verifikasi")
	}
	if !matchesFinalURL(resp.FinalURL, expectedParsed, WellKnownPath) {
		return false, "Respons file verifikasi dialihkan ke origin atau path yang berbeda dan ditolak demi keamanan."
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Sprintf("File verifikasi belum dapat diakses (HTTP %d). Pastikan file berada di %s.", resp.StatusCode, WellKnownPath)
	}
	body := strings.TrimPrefix(string(resp.Body), "\uFEFF")
	for _, line := range strings.Split(body, "\n") {
		if matchesTokenHash(line, expectedHash) {
			return true, ""
		}
	}
	return false, fmt.Sprintf("File %s dapat diakses, tetapi isinya tidak cocok dengan token verifikasi aktif.", WellKnownPath)
}

func (v *Verifier) checkMetaTag(ctx context.Context, baseURL, expectedHash string) (bool, string) {
	if v.httpClient == nil {
		return false, "Layanan pemeriksaan HTTP belum tersedia."
	}
	expectedParsed, err := url.ParseRequestURI(baseURL)
	if err != nil {
		return false, "URL website tidak valid untuk pemeriksaan halaman utama."
	}
	fetchCtx := safefetch.WithRedirectPolicy(ctx, safefetch.RedirectPolicy{
		SameOriginOnly: true,
	})
	resp, err := v.httpClient.Get(fetchCtx, baseURL)
	if err != nil {
		return false, mapSafeFetchError(err, "halaman utama")
	}
	if !matchesFinalURL(resp.FinalURL, expectedParsed, "") {
		return false, "Respons halaman utama dialihkan ke origin berbeda dan ditolak demi keamanan."
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Sprintf("Halaman utama belum dapat diakses (HTTP %d). Pastikan website aktif lalu coba lagi.", resp.StatusCode)
	}
	for _, value := range extractVerificationMetaContents(resp.Body, MetaTagName) {
		if matchesTokenHash(value, expectedHash) {
			return true, ""
		}
	}
	return false, fmt.Sprintf(`Tag <meta name="%s" content="..."> belum ditemukan atau nilainya tidak cocok pada bagian <head> halaman utama.`, MetaTagName)
}

func matchesFinalURL(rawFinalURL string, expected *url.URL, requiredPath string) bool {
	if rawFinalURL == "" || expected == nil {
		return false
	}
	finalParsed, err := url.ParseRequestURI(rawFinalURL)
	if err != nil {
		return false
	}
	if !safefetch.SameOrigin(expected, finalParsed) {
		return false
	}
	if requiredPath != "" && (finalParsed.EscapedPath() != requiredPath || finalParsed.RawQuery != "" || finalParsed.Fragment != "") {
		return false
	}
	return true
}

func mapSafeFetchError(err error, targetLabel string) string {
	switch {
	case errors.Is(err, safefetch.ErrCrossOriginRedirect):
		return fmt.Sprintf("Redirect lintas origin tidak diizinkan saat memeriksa %s. Pastikan URL mengarah langsung ke origin website ini.", targetLabel)
	case errors.Is(err, safefetch.ErrBlockedTarget):
		return fmt.Sprintf("Akses ke %s diblokir oleh kebijakan keamanan jaringan (anti-SSRF atau redirect path tidak sesuai).", targetLabel)
	case errors.Is(err, safefetch.ErrDisallowedPort):
		return fmt.Sprintf("Port pada URL %s tidak diizinkan untuk pemeriksaan otomatis.", targetLabel)
	case errors.Is(err, safefetch.ErrTooManyRedirects):
		return fmt.Sprintf("Pemeriksaan %s dihentikan karena terlalu banyak redirect.", targetLabel)
	case errors.Is(err, safefetch.ErrResponseTooLarge):
		return fmt.Sprintf("Ukuran respons %s melebihi batas aman pemeriksaan.", targetLabel)
	case errors.Is(err, safefetch.ErrInvalidURL):
		return fmt.Sprintf("Format URL %s tidak valid.", targetLabel)
	default:
		return fmt.Sprintf("Gagal menghubungi %s. Pastikan server aktif dan dapat dijangkau lalu coba lagi.", targetLabel)
	}
}

// extractVerificationMetaContents parses the document using the standard HTML5 parser
// and returns content values only from actual <meta> elements directly inside <head>.
func extractVerificationMetaContents(rawHTML []byte, targetName string) []string {
	doc, err := html.Parse(bytes.NewReader(rawHTML))
	if err != nil {
		return nil
	}
	head := findHeadElement(doc)
	if head == nil {
		return nil
	}
	var out []string
	for child := head.FirstChild; child != nil; child = child.NextSibling {
		if child.Type != html.ElementNode || child.DataAtom != atom.Meta {
			continue
		}
		var nameVal, contentVal string
		var hasName, hasContent bool
		for _, attr := range child.Attr {
			if attr.Namespace != "" {
				continue
			}
			switch strings.ToLower(attr.Key) {
			case "name":
				nameVal = attr.Val
				hasName = true
			case "content":
				contentVal = attr.Val
				hasContent = true
			}
		}
		if hasName && hasContent && strings.EqualFold(strings.TrimSpace(nameVal), targetName) {
			out = append(out, contentVal)
		}
	}
	return out
}

func findHeadElement(node *html.Node) *html.Node {
	if node.Type == html.ElementNode && node.DataAtom == atom.Html {
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == html.ElementNode && child.DataAtom == atom.Head {
				return child
			}
		}
		return nil
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findHeadElement(child); found != nil {
			return found
		}
	}
	return nil
}
