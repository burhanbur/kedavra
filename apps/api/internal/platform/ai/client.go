// Package ai provides an optional, server-configured Ollama client with strict
// prompt-injection boundaries and JSON schema validation. It never enables tool-calling.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultOllamaBaseURL = "http://127.0.0.1:11434"
	DefaultOllamaModel   = "qwen4:35b"
	DefaultTimeout       = 90 * time.Second
	DefaultConcurrency   = 1
	maxResponseBytes     = 1 * 1024 * 1024
)

var (
	ErrDisabled         = errors.New("ai local (ollama) nonaktif")
	ErrInvalidConfig    = errors.New("konfigurasi ollama tidak valid")
	ErrInvalidOutput    = errors.New("output ai tidak sesuai schema yang diharapkan")
	ErrUpstreamFailure  = errors.New("layanan ollama tidak tersedia atau gagal merespons")
	ErrRedirectRejected = errors.New("redirect dari ollama ditolak")
)

type Config struct {
	Enabled     bool
	BaseURL     string
	Model       string
	Timeout     time.Duration
	Concurrency int
}

type ChatResult struct {
	Content      string
	InputTokens  int
	OutputTokens int
	DurationMs   int
}

type OllamaClient struct {
	enabled    bool
	baseURL    string
	model      string
	httpClient *http.Client
}

// ValidateBaseURL verifies OLLAMA_BASE_URL is a clean server-configured HTTP(S) origin URL.
func ValidateBaseURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	parsed, err := url.ParseRequestURI(trimmed)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("%w: URL tidak valid", ErrInvalidConfig)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%w: skema harus http atau https", ErrInvalidConfig)
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("%w: OLLAMA_BASE_URL tidak boleh berisi kredensial, query, atau fragment", ErrInvalidConfig)
	}
	return trimmed, nil
}

func NewOllamaClient(cfg Config) (*OllamaClient, error) {
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = DefaultOllamaModel
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		baseURL = DefaultOllamaBaseURL
	}
	if cfg.Enabled {
		validated, err := ValidateBaseURL(baseURL)
		if err != nil {
			return nil, err
		}
		baseURL = validated
	}
	var transport *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = dt.Clone()
	} else {
		transport = &http.Transport{}
	}
	// Explicitly disable process/environment proxies for local Ollama requests.
	transport.Proxy = nil
	return &OllamaClient{
		enabled: cfg.Enabled,
		baseURL: strings.TrimRight(baseURL, "/"),
		model:   model,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return ErrRedirectRejected
			},
		},
	}, nil
}

func (c *OllamaClient) Enabled() bool { return c != nil && c.enabled }
func (c *OllamaClient) Model() string {
	if c == nil || c.model == "" {
		return DefaultOllamaModel
	}
	return c.model
}

type ollamaChatRequest struct {
	Model    string              `json:"model"`
	Stream   bool                `json:"stream"`
	Format   string              `json:"format"`
	Options  map[string]any      `json:"options"`
	Messages []ollamaChatMessage `json:"messages"`
	// Intentionally no "tools" field: AI is strictly read-only annotation only.
}

type ollamaChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ollamaChatResponse struct {
	Message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	} `json:"message"`
	PromptEvalCount int `json:"prompt_eval_count"`
	EvalCount       int `json:"eval_count"`
}

// Chat sends a single non-streaming JSON-formatted request to the configured Ollama endpoint.
func (c *OllamaClient) Chat(ctx context.Context, systemPrompt, userPrompt string) (ChatResult, error) {
	if !c.Enabled() {
		return ChatResult{}, ErrDisabled
	}
	reqBody, err := json.Marshal(ollamaChatRequest{
		Model:   c.model,
		Stream:  false,
		Format:  "json",
		Options: map[string]any{"temperature": 0.1},
		Messages: []ollamaChatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: userPrompt},
		},
	})
	if err != nil {
		return ChatResult{}, fmt.Errorf("encode ollama request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/chat", bytes.NewReader(reqBody))
	if err != nil {
		return ChatResult{}, fmt.Errorf("build ollama request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	start := time.Now()
	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, ErrRedirectRejected) {
			return ChatResult{}, ErrRedirectRejected
		}
		return ChatResult{}, fmt.Errorf("%w: %v", ErrUpstreamFailure, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return ChatResult{}, fmt.Errorf("%w: HTTP %d", ErrUpstreamFailure, resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return ChatResult{}, fmt.Errorf("%w: read body", ErrUpstreamFailure)
	}
	if int64(len(raw)) > maxResponseBytes {
		return ChatResult{}, fmt.Errorf("%w: response terlalu besar", ErrInvalidOutput)
	}

	var parsed ollamaChatResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return ChatResult{}, fmt.Errorf("%w: json envelope tidak valid", ErrInvalidOutput)
	}
	dur := int(time.Since(start).Milliseconds())
	if dur < 0 {
		dur = 0
	}
	return ChatResult{
		Content:      strings.TrimSpace(parsed.Message.Content),
		InputTokens:  max(0, parsed.PromptEvalCount),
		OutputTokens: max(0, parsed.EvalCount),
		DurationMs:   dur,
	}, nil
}
