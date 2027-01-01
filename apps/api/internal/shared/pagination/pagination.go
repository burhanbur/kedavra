package pagination

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
)

const (
	DefaultPage    = 1
	DefaultPerPage = 20
	MaxPerPage     = 100
)

// Params contains validated pagination values.
type Params struct {
	Page    int
	PerPage int
}

// Parse validates pagination query values and applies safe defaults.
func Parse(pageValue, perPageValue string) (Params, error) {
	page, err := parsePositive(pageValue, DefaultPage)
	if err != nil {
		return Params{}, fmt.Errorf("page harus berupa angka positif")
	}
	perPage, err := parsePositive(perPageValue, DefaultPerPage)
	if err != nil || perPage > MaxPerPage {
		return Params{}, fmt.Errorf("per_page harus berupa angka antara 1 dan %d", MaxPerPage)
	}
	if page-1 > math.MaxInt/perPage {
		return Params{}, fmt.Errorf("kombinasi page dan per_page melebihi batas offset")
	}
	return Params{Page: page, PerPage: perPage}, nil
}

func (p Params) Offset() int {
	return (p.Page - 1) * p.PerPage
}

func (p Params) Meta(total int64) response.PaginationMeta {
	totalPages := 0
	if total > 0 {
		totalPages = int((total + int64(p.PerPage) - 1) / int64(p.PerPage))
	}
	return response.PaginationMeta{
		Page:       p.Page,
		PerPage:    p.PerPage,
		Total:      total,
		TotalPages: totalPages,
	}
}

func parsePositive(value string, fallback int) (int, error) {
	if strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 {
		return 0, fmt.Errorf("invalid positive integer")
	}
	return parsed, nil
}
