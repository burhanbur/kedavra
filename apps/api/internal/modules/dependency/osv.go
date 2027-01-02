package dependency

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var safeVulnIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type OSVClient interface {
	QueryBatch(ctx context.Context, pkgs []Package) ([]PackageVulns, error)
}

type HTTPOSVClient struct {
	Enabled    bool
	Endpoint   string
	Timeout    time.Duration
	MaxRespLen int64
	httpClient *http.Client
}

func NewHTTPOSVClient(enabled bool, endpoint string, timeout time.Duration) *HTTPOSVClient {
	if strings.TrimSpace(endpoint) == "" {
		endpoint = DefaultOSVURL
	}
	if timeout <= 0 {
		timeout = DefaultOSVTimeout
	}
	tr := &http.Transport{
		Proxy: nil, // Never leak outbound calls through inherited process proxies.
	}
	return &HTTPOSVClient{
		Enabled:    enabled,
		Endpoint:   strings.TrimSpace(endpoint),
		Timeout:    timeout,
		MaxRespLen: MaxOSVResponseBytes,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("osv redirect disabled")
			},
		},
	}
}

func osvEcosystemName(eco string) string {
	switch eco {
	case EcosystemNPM:
		return "npm"
	case EcosystemComposer:
		return "Packagist"
	case EcosystemGo:
		return "Go"
	case EcosystemPip:
		return "PyPI"
	default:
		return eco
	}
}

type osvBatchReq struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version string `json:"version"`
}

type osvBatchResp struct {
	Results []struct {
		Vulns []struct {
			ID               string `json:"id"`
			Summary          string `json:"summary"`
			DatabaseSpecific struct {
				Severity string `json:"severity"`
			} `json:"database_specific"`
		} `json:"vulns"`
	} `json:"results"`
}

func (c *HTTPOSVClient) QueryBatch(ctx context.Context, pkgs []Package) ([]PackageVulns, error) {
	if !c.Enabled {
		return nil, errors.New("layanan OSV API sedang nonaktif di server (OSV_ENABLED=false)")
	}
	results := make([]PackageVulns, 0)
	for start := 0; start < len(pkgs); start += osvBatchSize {
		end := start + osvBatchSize
		if end > len(pkgs) {
			end = len(pkgs)
		}
		chunk := pkgs[start:end]
		reqBody := osvBatchReq{Queries: make([]osvQuery, 0, len(chunk))}
		for _, p := range chunk {
			var q osvQuery
			q.Package.Name = p.Name
			q.Package.Ecosystem = osvEcosystemName(p.Ecosystem)
			q.Version = p.Version
			reqBody.Queries = append(reqBody.Queries, q)
		}
		payload, err := json.Marshal(reqBody)
		if err != nil {
			return nil, err
		}
		reqCtx, cancel := context.WithTimeout(ctx, c.Timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.Endpoint, bytes.NewReader(payload))
		if err != nil {
			cancel()
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.httpClient.Do(req)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("query OSV gagal: %w", err)
		}
		limit := c.MaxRespLen
		if limit <= 0 {
			limit = MaxOSVResponseBytes
		}
		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil {
			return nil, readErr
		}
		if int64(len(bodyBytes)) > limit {
			return nil, errors.New("response OSV melebihi batas ukuran maksimum")
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("OSV API mengembalikan status %d", resp.StatusCode)
		}
		var parsed osvBatchResp
		if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
			return nil, fmt.Errorf("gagal membaca JSON response OSV: %w", err)
		}
		for i, r := range parsed.Results {
			if i >= len(chunk) || len(r.Vulns) == 0 {
				continue
			}
			vulns := make([]Vulnerability, 0, len(r.Vulns))
			for _, v := range r.Vulns {
				id := strings.TrimSpace(v.ID)
				if !safeVulnIDPattern.MatchString(id) {
					continue
				}
				sev := normalizeSeverity(v.DatabaseSpecific.Severity)
				sum := strings.ReplaceAll(strings.TrimSpace(v.Summary), "<", "")
				sum = strings.ReplaceAll(sum, ">", "")
				if len([]rune(sum)) > 400 {
					sum = string([]rune(sum)[:400])
				}
				if sum == "" {
					sum = fmt.Sprintf("Komponen %s versi %s memiliki kerentanan yang tercatat (%s).", chunk[i].Name, chunk[i].Version, id)
				}
				vulns = append(vulns, Vulnerability{ID: id, Summary: sum, Severity: sev})
			}
			if len(vulns) > 0 {
				results = append(results, PackageVulns{Package: chunk[i], Vulns: vulns})
			}
		}
	}
	return results, nil
}

func normalizeSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "moderate", "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "medium"
	}
}
