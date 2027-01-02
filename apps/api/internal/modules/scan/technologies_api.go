package scan

import (
	"context"
	"net/http"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	"github.com/gofiber/fiber/v2"
)

func (h *Handler) ListTechnologies(c *fiber.Ctx) error {
	items, err := h.service.ListTechnologies(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Inventaris teknologi berhasil diambil.", items, nil)
}

func (s *Service) ListTechnologies(ctx context.Context, rawAssetID string) ([]AssetTechnologyResponse, error) {
	assetID, err := parseUUID(rawAssetID, "ID asset harus berupa UUID valid.")
	if err != nil {
		return nil, err
	}
	if _, err := s.repo.GetAssetTarget(ctx, assetID); err != nil {
		return nil, mapError(err)
	}
	rows, err := s.repo.ListAssetTechnologies(ctx, assetID)
	if err != nil {
		return nil, apperror.Internal(err)
	}
	out := make([]AssetTechnologyResponse, 0, len(rows))
	for _, r := range rows {
		isEOL, reason := EvaluateStackEOL(r.Name, r.Version)
		out = append(out, AssetTechnologyResponse{
			ID:          r.ID,
			AssetID:     r.AssetID,
			Name:        r.Name,
			Version:     r.Version,
			Category:    r.Category,
			Confidence:  r.Confidence,
			IsEOL:       isEOL,
			EOLReason:   reason,
			FirstSeenAt: r.FirstSeenAt,
			LastSeenAt:  r.LastSeenAt,
		})
	}
	return out, nil
}
