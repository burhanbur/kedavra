package whitebox

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	ErrInvalidGitURL    = errors.New("URL repositori Git tidak valid atau tidak diizinkan")
	ErrInvalidGitBranch = errors.New("nama branch Git tidak valid")

	defaultAllowedPublicGitHosts = map[string]struct{}{
		"github.com": {},
		"gitlab.com": {},
		"gitea.com":  {},
	}
	safeBranchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$`)
	shellMetaChars    = ";|&$`()<>\\\"'\r\n\t "
)

// ValidateGitRepoURL strictly enforces https://, blocks file://, ssh://, git://, http://,
// userinfo, queries, fragments, shell metacharacters, IP literals (unless explicitly allowlisted),
// and restricts hosts to ALLOWED_GIT_HOSTS (or standard public hosts if empty).
func ValidateGitRepoURL(rawURL string, allowedHosts []string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") || strings.ContainsAny(trimmed, shellMetaChars) {
		return "", ErrInvalidGitURL
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", ErrInvalidGitURL
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return "", fmt.Errorf("%w: wajib menggunakan https://", ErrInvalidGitURL)
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", ErrInvalidGitURL
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" || strings.HasPrefix(host, "-") {
		return "", ErrInvalidGitURL
	}
	if parsed.Path == "" || parsed.Path == "/" || strings.Contains(parsed.Path, "..") {
		return "", ErrInvalidGitURL
	}

	port := parsed.Port()
	if port != "" {
		portNum, pErr := strconv.Atoi(port)
		if pErr != nil || portNum < 1 || portNum > 65535 {
			return "", fmt.Errorf("%w: port HTTPS tidak valid", ErrInvalidGitURL)
		}
	}

	if len(allowedHosts) > 0 {
		ok := false
		for _, h := range allowedHosts {
			norm := strings.Trim(strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, "."))), "[]")
			if norm == "" || strings.Contains(norm, "*") {
				continue
			}
			if host == norm {
				ok = true
				break
			}
		}
		if !ok {
			return "", fmt.Errorf("%w: host %q tidak ada di ALLOWED_GIT_HOSTS", ErrInvalidGitURL, host)
		}
	} else {
		// Reject raw IP literals and non-standard hosts when ALLOWED_GIT_HOSTS is unset.
		if _, parseErr := netip.ParseAddr(host); parseErr == nil {
			return "", fmt.Errorf("%w: IP literal wajib didaftarkan di ALLOWED_GIT_HOSTS", ErrInvalidGitURL)
		}
		if _, ok := defaultAllowedPublicGitHosts[host]; !ok {
			return "", fmt.Errorf("%w: host internal %q wajib didaftarkan di ALLOWED_GIT_HOSTS", ErrInvalidGitURL, host)
		}
	}

	parsed.Scheme = "https"
	if port != "" && port != "443" {
		parsed.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		parsed.Host = "[" + host + "]"
	} else {
		parsed.Host = host
	}
	return parsed.String(), nil
}

func ValidateGitBranch(branch string) (string, error) {
	b := strings.TrimSpace(branch)
	if b == "" {
		return "main", nil
	}
	if strings.Contains(b, "..") || strings.ContainsAny(b, shellMetaChars) || !safeBranchPattern.MatchString(b) {
		return "", ErrInvalidGitBranch
	}
	return b, nil
}

// BuildGitCloneArgs builds a shell-free read-only shallow clone argv slice with hooks & symlinks disabled.
func BuildGitCloneArgs(safeURL, safeBranch, destDir string) []string {
	return []string{
		"clone",
		"--depth", "1",
		"--single-branch",
		"--branch", safeBranch,
		"--no-tags",
		"--config", "core.hooksPath=/dev/null",
		"--config", "core.symlinks=false",
		"--",
		safeURL,
		destDir,
	}
}
