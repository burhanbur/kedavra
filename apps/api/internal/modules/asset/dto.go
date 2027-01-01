package asset

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	VerificationUnverified = "unverified"
	maxTagsCount           = 20
	maxTagLength           = 40
	maxNotesLength         = 2000
)

// NullableString distinguishes an omitted JSON field from an explicit null or string value.
type NullableString struct {
	Set   bool
	Value *string
}

func (n *NullableString) UnmarshalJSON(data []byte) error {
	n.Set = true
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		n.Value = nil
		return nil
	}
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	n.Value = &value
	return nil
}

type CreateRequest struct {
	Name        string   `json:"name" validate:"required,min=1,max=150"`
	BaseURL     string   `json:"base_url" validate:"required,max=512"`
	Environment string   `json:"environment" validate:"required,oneof=production staging development lab"`
	AppStack    string   `json:"app_stack" validate:"required,oneof=laravel go_fiber react wordpress ojs codeigniter3 express other"`
	ProxyType   string   `json:"proxy_type" validate:"required,oneof=none nginx apache2 haproxy cloudflare other"`
	Criticality string   `json:"criticality" validate:"required,oneof=low medium high critical"`
	Tags        []string `json:"tags" validate:"max=20"`
	Notes       *string  `json:"notes" validate:"omitempty,max=2000"`
}

type UpdateRequest struct {
	Name        *string        `json:"name" validate:"omitempty,min=1,max=150"`
	BaseURL     *string        `json:"base_url" validate:"omitempty,max=512"`
	Environment *string        `json:"environment" validate:"omitempty,oneof=production staging development lab"`
	AppStack    *string        `json:"app_stack" validate:"omitempty,oneof=laravel go_fiber react wordpress ojs codeigniter3 express other"`
	ProxyType   *string        `json:"proxy_type" validate:"omitempty,oneof=none nginx apache2 haproxy cloudflare other"`
	Criticality *string        `json:"criticality" validate:"omitempty,oneof=low medium high critical"`
	Tags        *[]string      `json:"tags" validate:"omitempty,max=20"`
	Notes       NullableString `json:"notes"`
}

type ListFilter struct {
	Search             string
	Environment        string
	AppStack           string
	VerificationStatus string
}

type Response struct {
	ID                   uuid.UUID  `json:"id"`
	Name                 string     `json:"name"`
	BaseURL              string     `json:"base_url"`
	Hostname             string     `json:"hostname"`
	Environment          string     `json:"environment"`
	AppStack             string     `json:"app_stack"`
	ProxyType            string     `json:"proxy_type"`
	Criticality          string     `json:"criticality"`
	VerificationStatus   string     `json:"verification_status"`
	VerifiedAt           *time.Time `json:"verified_at"`
	OwnerID              uuid.UUID  `json:"owner_id"`
	ActiveScanApprovedBy *uuid.UUID `json:"active_scan_approved_by"`
	ActiveScanApprovedAt *time.Time `json:"active_scan_approved_at"`
	HealthScore          *int       `json:"health_score"`
	LastScanAt           *time.Time `json:"last_scan_at"`
	Tags                 []string   `json:"tags"`
	Notes                *string    `json:"notes"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

// NormalizeBaseURL validates an HTTP(S) target URL, rejects embedded credentials,
// query strings, fragments, and ambiguous numeric hosts, and extracts a normalized lowercase hostname.
func NormalizeBaseURL(raw string) (string, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\t ") {
		return "", "", fmt.Errorf("URL website wajib diisi dan tidak boleh mengandung spasi atau karakter kontrol")
	}
	parsed, err := url.ParseRequestURI(trimmed)
	if err != nil || parsed.Opaque != "" {
		return "", "", fmt.Errorf("format URL website tidak valid")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", fmt.Errorf("URL website hanya mendukung skema http atau https")
	}
	if parsed.User != nil {
		return "", "", fmt.Errorf("URL website tidak boleh memuat kredensial (user:pass@host)")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" || strings.Contains(trimmed, "?") || strings.Contains(trimmed, "#") {
		return "", "", fmt.Errorf("URL website tidak boleh memuat query string atau fragment")
	}

	rawHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parsed.Hostname()), "."))
	if rawHost == "" {
		return "", "", fmt.Errorf("hostname website wajib diisi")
	}
	if isAmbiguousIPv4(rawHost) {
		return "", "", fmt.Errorf("format IP pada hostname tidak valid")
	}
	hostname := rawHost
	if addr, parseErr := netip.ParseAddr(rawHost); parseErr == nil {
		if addr.Zone() != "" {
			return "", "", fmt.Errorf("alamat IPv6 zoned tidak diizinkan")
		}
		hostname = addr.Unmap().String()
	}

	hostPort := hostname
	if strings.Contains(hostname, ":") {
		hostPort = "[" + hostname + "]"
	}
	if portStr := parsed.Port(); portStr != "" {
		port, portErr := strconv.Atoi(portStr)
		if portErr != nil || port < 1 || port > 65535 {
			return "", "", fmt.Errorf("port URL harus berada pada rentang 1-65535")
		}
		if !((scheme == "http" && port == 80) || (scheme == "https" && port == 443)) {
			hostPort = net.JoinHostPort(hostname, strconv.Itoa(port))
		}
	}

	cleanPath := strings.TrimRight(parsed.EscapedPath(), "/")
	normalizedURL := scheme + "://" + hostPort + cleanPath
	if len(normalizedURL) > 512 {
		return "", "", fmt.Errorf("URL website maksimal 512 karakter")
	}
	if len(hostname) > 255 {
		return "", "", fmt.Errorf("hostname maksimal 255 karakter")
	}
	return normalizedURL, hostname, nil
}

func isAmbiguousIPv4(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is4() {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) > 4 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			return true
		}
		if strings.HasPrefix(label, "0x") || strings.HasPrefix(label, "0X") {
			if _, err := strconv.ParseUint(label[2:], 16, 32); err != nil {
				return false
			}
			continue
		}
		if _, err := strconv.ParseUint(label, 10, 32); err != nil {
			return false
		}
	}
	return true
}

// NormalizeTags trims, lowercases, deduplicates, and bounds asset tags.
func NormalizeTags(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		tag := strings.ToLower(strings.TrimSpace(item))
		if tag == "" {
			continue
		}
		if len(tag) > maxTagLength {
			return nil, fmt.Errorf("setiap tag maksimal %d karakter", maxTagLength)
		}
		if _, dup := seen[tag]; dup {
			continue
		}
		seen[tag] = struct{}{}
		out = append(out, tag)
		if len(out) > maxTagsCount {
			return nil, fmt.Errorf("maksimal %d tag per website", maxTagsCount)
		}
	}
	return out, nil
}

func toResponse(a Asset) Response {
	var tags []string
	if len(a.Tags) > 0 {
		_ = json.Unmarshal(a.Tags, &tags)
	}
	if tags == nil {
		tags = []string{}
	}
	return Response{
		ID:                   a.ID,
		Name:                 a.Name,
		BaseURL:              a.BaseURL,
		Hostname:             a.Hostname,
		Environment:          a.Environment,
		AppStack:             a.AppStack,
		ProxyType:            a.ProxyType,
		Criticality:          a.Criticality,
		VerificationStatus:   a.VerificationStatus,
		VerifiedAt:           a.VerifiedAt,
		OwnerID:              a.OwnerID,
		ActiveScanApprovedBy: a.ActiveScanApprovedBy,
		ActiveScanApprovedAt: a.ActiveScanApprovedAt,
		HealthScore:          a.HealthScore,
		LastScanAt:           a.LastScanAt,
		Tags:                 tags,
		Notes:                a.Notes,
		CreatedAt:            a.CreatedAt,
		UpdatedAt:            a.UpdatedAt,
	}
}
