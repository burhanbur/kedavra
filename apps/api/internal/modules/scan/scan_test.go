package scan

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestFindingFingerprint(t *testing.T) {
	assetA := uuid.New()
	assetB := uuid.New()

	fp1 := FindingFingerprint(assetA, "HEADER_MISSING_CSP", "https://example.test/")
	fp2 := FindingFingerprint(assetA, "  header_missing_csp ", " https://example.test/ ")
	if fp1 != fp2 {
		t.Fatalf("expected normalized fingerprints equal: %q != %q", fp1, fp2)
	}
	if len(fp1) != 64 {
		t.Fatalf("expected 64-char SHA-256 hex digest, got %d (%q)", len(fp1), fp1)
	}
	if fp1 == FindingFingerprint(assetB, "HEADER_MISSING_CSP", "https://example.test/") {
		t.Fatal("different assets must produce different fingerprints")
	}
	if fp1 == FindingFingerprint(assetA, "HEADER_MISSING_CSP", "https://example.test/login") {
		t.Fatal("different locations must produce different fingerprints")
	}
}

func TestDefaultKeywordRulesValidAndUnique(t *testing.T) {
	rules := DefaultKeywordRules()
	if len(rules) < 25 {
		t.Fatalf("expected substantial Indonesian default ruleset, got %d", len(rules))
	}
	validMatch := map[string]bool{MatchSubstring: true, MatchWord: true, MatchRegex: true}
	validCat := map[string]bool{
		KeywordCategoryJudol: true, KeywordCategorySlot: true, KeywordCategoryTogel: true,
		KeywordCategorySpam: true, KeywordCategoryPhishing: true,
	}
	seen := make(map[string]struct{}, len(rules))
	for _, r := range rules {
		if r.Keyword == "" || r.Keyword != strings.ToLower(strings.TrimSpace(r.Keyword)) {
			t.Fatalf("keyword must be lowercase trimmed, got %q", r.Keyword)
		}
		if !validMatch[r.MatchType] || !validCat[r.Category] {
			t.Fatalf("invalid match/category on %+v", r)
		}
		if r.Weight < 1 || r.Weight > 100 {
			t.Fatalf("weight out of range 1..100 on %+v", r)
		}
		if r.MatchType == MatchRegex {
			t.Fatalf("default rules should avoid regex ReDoS risk: %+v", r)
		}
		key := r.Keyword + "|" + r.MatchType + "|" + r.Category
		if _, dup := seen[key]; dup {
			t.Fatalf("duplicate default keyword rule: %s", key)
		}
		seen[key] = struct{}{}
	}
}
