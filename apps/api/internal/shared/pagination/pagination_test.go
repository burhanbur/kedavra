package pagination

import (
	"math"
	"strconv"
	"testing"
)

func TestParse(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		page, perPage string
		want          Params
		wantErr       bool
	}{
		{name: "defaults", want: Params{Page: 1, PerPage: 20}},
		{name: "explicit", page: "2", perPage: "50", want: Params{Page: 2, PerPage: 50}},
		{name: "invalid page", page: "0", wantErr: true},
		{name: "per page too large", perPage: "101", wantErr: true},
		{name: "max safe offset", page: strconv.Itoa(math.MaxInt/100 + 1), perPage: "100", want: Params{Page: math.MaxInt/100 + 1, PerPage: 100}},
		{name: "offset overflow just over max", page: strconv.Itoa(math.MaxInt/100 + 2), perPage: "100", wantErr: true},
		{name: "offset overflow max int", page: strconv.Itoa(math.MaxInt), perPage: "2", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := Parse(test.page, test.perPage)
			if (err != nil) != test.wantErr {
				t.Fatalf("Parse() error = %v, wantErr %v", err, test.wantErr)
			}
			if !test.wantErr && result != test.want {
				t.Fatalf("Parse() = %+v, want %+v", result, test.want)
			}
		})
	}
}

func TestParamsMeta(t *testing.T) {
	t.Parallel()
	meta := (Params{Page: 2, PerPage: 20}).Meta(41)
	if meta.TotalPages != 3 || meta.Total != 41 || meta.Page != 2 {
		t.Fatalf("Meta() = %+v", meta)
	}
}
