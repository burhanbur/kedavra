package findingcollab

import (
	"strings"
	"testing"
)

func TestSanitizeOriginalFilename(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"../../evil.png", "evil.png"},
		{`C:\Users\me\poc "1";\r\n.txt`, "r\n.txt"},
		{"", "bukti"},
		{"..", "bukti"},
		{"bukti\r\nX-Injected: 1.pdf", "buktiX-Injected: 1.pdf"},
		{"screenshot satu.png", "screenshot satu.png"},
	}
	for _, tc := range cases {
		got := SanitizeOriginalFilename(tc.in)
		if strings.ContainsAny(got, "\"';\r\n/\\") {
			t.Fatalf("unsafe filename output for %q: %q", tc.in, got)
		}
		if got == "" || got == "." || got == ".." {
			t.Fatalf("invalid fallback filename for %q: %q", tc.in, got)
		}
	}
	if len(SanitizeOriginalFilename(strings.Repeat("a", 300)+".png")) > 200 {
		t.Fatal("sanitized filename exceeded 200 bytes")
	}
}

func TestValidateCommentBody(t *testing.T) {
	if _, err := validateCommentBody("   \n\t "); err == nil {
		t.Fatal("blank comment must fail")
	}
	if _, err := validateCommentBody(strings.Repeat("a", MaxCommentRunes+1)); err == nil {
		t.Fatal("oversized comment must fail")
	}
	got, err := validateCommentBody("  Sudah ditambal di commit abc123  ")
	if err != nil || got != "Sudah ditambal di commit abc123" {
		t.Fatalf("unexpected valid comment: %q err=%v", got, err)
	}
}
