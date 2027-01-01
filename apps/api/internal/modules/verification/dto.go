package verification

import (
	"fmt"
	"net/url"
	"time"

	"github.com/google/uuid"
)

const (
	WellKnownPath = "/.well-known/kedavra-verify.txt"
	MetaTagName   = "kedavra-verification"
	DNSTXTPrefix  = "_kedavra-verify."
)

type CreateRequest struct {
	Method string `json:"method" validate:"required,oneof=dns_txt http_well_known meta_tag"`
}

type Instructions struct {
	DNSRecordName  string `json:"dns_record_name,omitempty"`
	DNSRecordValue string `json:"dns_record_value,omitempty"`
	FileURL        string `json:"file_url,omitempty"`
	FileContent    string `json:"file_content,omitempty"`
	MetaTagURL     string `json:"meta_tag_url,omitempty"`
	MetaTagHTML    string `json:"meta_tag_html,omitempty"`
}

type Response struct {
	ID         uuid.UUID  `json:"id"`
	AssetID    uuid.UUID  `json:"asset_id"`
	Method     string     `json:"method"`
	Status     string     `json:"status"`
	LastError  *string    `json:"last_error"`
	ExpiresAt  time.Time  `json:"expires_at"`
	VerifiedAt *time.Time `json:"verified_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

// ChallengeResponse is returned exactly once when a verification challenge is created.
// It exposes the raw token for one-time user setup; the server only persists TokenHash.
type ChallengeResponse struct {
	Response
	Token        string       `json:"token"`
	Instructions Instructions `json:"instructions"`
}

func toResponse(v AssetVerification) Response {
	return Response{
		ID:         v.ID,
		AssetID:    v.AssetID,
		Method:     v.Method,
		Status:     v.Status,
		LastError:  v.LastError,
		ExpiresAt:  v.ExpiresAt,
		VerifiedAt: v.VerifiedAt,
		CreatedAt:  v.CreatedAt,
	}
}

func buildInstructions(asset AssetSnapshot, method, token string) (Instructions, error) {
	switch method {
	case MethodDNSTXT:
		return Instructions{
			DNSRecordName:  DNSTXTPrefix + asset.Hostname,
			DNSRecordValue: token,
		}, nil
	case MethodHTTPWellKnown:
		fileURL, err := wellKnownURL(asset.BaseURL)
		if err != nil {
			return Instructions{}, err
		}
		return Instructions{
			FileURL:     fileURL,
			FileContent: token,
		}, nil
	case MethodMetaTag:
		return Instructions{
			MetaTagURL:  asset.BaseURL,
			MetaTagHTML: fmt.Sprintf(`<meta name="%s" content="%s" />`, MetaTagName, token),
		}, nil
	default:
		return Instructions{}, fmt.Errorf("metode verifikasi tidak dikenal: %s", method)
	}
}

func wellKnownURL(baseURL string) (string, error) {
	parsed, err := url.ParseRequestURI(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("URL website tidak valid")
	}
	return parsed.Scheme + "://" + parsed.Host + WellKnownPath, nil
}
