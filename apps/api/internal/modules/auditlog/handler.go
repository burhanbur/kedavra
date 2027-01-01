package auditlog

import (
	"net/http"
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// Handler exposes read-only audit log HTTP endpoints.
type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

func (h *Handler) List(c *fiber.Ctx) error {
	params, err := pagination.Parse(c.Query("page"), c.Query("per_page"))
	if err != nil {
		return apperror.BadRequest(err.Error())
	}

	filter := ListFilter{
		Action:       c.Query("action"),
		ResourceType: c.Query("resource_type"),
	}
	if rawResourceID := strings.TrimSpace(c.Query("resource_id")); rawResourceID != "" {
		parsed, parseErr := uuid.Parse(rawResourceID)
		if parseErr != nil {
			return apperror.BadRequest("resource_id harus berupa UUID valid.")
		}
		filter.ResourceID = &parsed
	}
	if rawActorID := strings.TrimSpace(c.Query("actor_id")); rawActorID != "" {
		parsed, parseErr := uuid.Parse(rawActorID)
		if parseErr != nil {
			return apperror.BadRequest("actor_id harus berupa UUID valid.")
		}
		filter.ActorID = &parsed
	}

	items, total, err := h.service.List(c.UserContext(), params, filter)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Data audit log berhasil diambil.", items, params.Meta(total))
}
