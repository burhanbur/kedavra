package middleware

import "testing"

func TestBearerToken(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		header string
		want   string
		ok     bool
	}{
		{name: "valid", header: "Bearer token-value", want: "token-value", ok: true},
		{name: "case insensitive", header: "bearer token-value", want: "token-value", ok: true},
		{name: "missing", header: "", ok: false},
		{name: "wrong scheme", header: "Basic token-value", ok: false},
		{name: "extra field", header: "Bearer token extra", ok: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual, ok := bearerToken(test.header)
			if actual != test.want || ok != test.ok {
				t.Fatalf("bearerToken(%q) = (%q, %v), want (%q, %v)", test.header, actual, ok, test.want, test.ok)
			}
		})
	}
}
