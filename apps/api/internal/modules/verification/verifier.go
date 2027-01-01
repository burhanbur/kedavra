package verification

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"unicode"

	"github.com/bmafazi/kedavra/apps/api/internal/platform/safefetch"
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
	resp, err := v.httpClient.Get(ctx, fileURL)
	if err != nil {
		return false, mapSafeFetchError(err, "file verifikasi")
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
	resp, err := v.httpClient.Get(ctx, baseURL)
	if err != nil {
		return false, mapSafeFetchError(err, "halaman utama")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Sprintf("Halaman utama belum dapat diakses (HTTP %d). Pastikan website aktif lalu coba lagi.", resp.StatusCode)
	}
	for _, value := range extractVerificationMetaContents(string(resp.Body), MetaTagName) {
		if matchesTokenHash(value, expectedHash) {
			return true, ""
		}
	}
	return false, fmt.Sprintf(`Tag <meta name="%s" content="..."> belum ditemukan atau nilainya tidak cocok pada halaman utama.`, MetaTagName)
}

func mapSafeFetchError(err error, targetLabel string) string {
	switch {
	case errors.Is(err, safefetch.ErrBlockedTarget):
		return fmt.Sprintf("Akses ke %s diblokir oleh kebijakan keamanan jaringan (anti-SSRF).", targetLabel)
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

// extractVerificationMetaContents scans HTML <meta> tags inside <head> (or document before <body>),
// skipping comments, <script>, and <style> blocks without backtracking regexes.
func extractVerificationMetaContents(html, targetName string) []string {
	lower := strings.ToLower(html)
	targetName = strings.ToLower(targetName)
	var out []string
	i := 0
	n := len(html)

	for i < n {
		lt := strings.IndexByte(lower[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		if strings.HasPrefix(lower[i:], "<!--") {
			end := strings.Index(lower[i+4:], "-->")
			if end < 0 {
				break
			}
			i += 4 + end + 3
			continue
		}
		if strings.HasPrefix(lower[i:], "</head") || strings.HasPrefix(lower[i:], "<body") {
			break
		}
		if strings.HasPrefix(lower[i:], "<script") {
			end := strings.Index(lower[i+7:], "</script")
			if end < 0 {
				break
			}
			i += 7 + end + 8
			continue
		}
		if strings.HasPrefix(lower[i:], "<style") {
			end := strings.Index(lower[i+6:], "</style")
			if end < 0 {
				break
			}
			i += 6 + end + 7
			continue
		}
		if strings.HasPrefix(lower[i:], "<meta") && i+5 < n && (unicode.IsSpace(rune(html[i+5])) || html[i+5] == '/' || html[i+5] == '>') {
			tagEnd := findTagEnd(html, i+5)
			if tagEnd < 0 {
				break
			}
			attrs := parseHTMLAttrs(html[i+5 : tagEnd])
			if strings.EqualFold(strings.TrimSpace(attrs["name"]), targetName) {
				if content, ok := attrs["content"]; ok {
					out = append(out, content)
				}
			}
			i = tagEnd + 1
			continue
		}
		i++
	}
	return out
}

func findTagEnd(s string, start int) int {
	var quote byte
	for i := start; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '>' {
			return i
		}
	}
	return -1
}

func parseHTMLAttrs(raw string) map[string]string {
	attrs := make(map[string]string)
	i := 0
	n := len(raw)
	for i < n {
		for i < n && (unicode.IsSpace(rune(raw[i])) || raw[i] == '/') {
			i++
		}
		if i >= n {
			break
		}
		nameStart := i
		for i < n && !unicode.IsSpace(rune(raw[i])) && raw[i] != '=' && raw[i] != '/' {
			i++
		}
		name := strings.ToLower(raw[nameStart:i])
		for i < n && unicode.IsSpace(rune(raw[i])) {
			i++
		}
		if i >= n || raw[i] != '=' {
			if name != "" {
				attrs[name] = ""
			}
			continue
		}
		i++ // skip '='
		for i < n && unicode.IsSpace(rune(raw[i])) {
			i++
		}
		if i >= n {
			break
		}
		var val string
		if raw[i] == '"' || raw[i] == '\'' {
			quote := raw[i]
			i++
			valStart := i
			for i < n && raw[i] != quote {
				i++
			}
			val = raw[valStart:i]
			if i < n {
				i++
			}
		} else {
			valStart := i
			for i < n && !unicode.IsSpace(rune(raw[i])) && raw[i] != '/' {
				i++
			}
			val = raw[valStart:i]
		}
		if name != "" {
			attrs[name] = val
		}
	}
	return attrs
}
