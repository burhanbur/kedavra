package scan

import (
	"net/http"

	httpprincipal "github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

type Handler struct {
	service   *Service
	validator *sharedvalidation.Validator
}

func NewHandler(service *Service, validator *sharedvalidation.Validator) *Handler {
	return &Handler{service: service, validator: validator}
}

func (h *Handler) Trigger(c *fiber.Ctx) error {
	var req TriggerScanRequest
	if err := c.BodyParser(&req); err != nil {
		return apperror.BadRequest("Format JSON tidak valid.")
	}
	if details := h.validator.Struct(req); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", details)
	}
	actorID, ok := currentActorID(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	run, err := h.service.Trigger(c.UserContext(), c.Params("id"), req, actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusAccepted, "Scan berhasil dimasukkan ke antrean.", run, nil)
}

func (h *Handler) ListByAsset(c *fiber.Ctx) error {
	params, err := pagination.Parse(c.Query("page"), c.Query("per_page"))
	if err != nil {
		return apperror.BadRequest(err.Error())
	}
	items, total, err := h.service.ListByAsset(c.UserContext(), c.Params("id"), params)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Riwayat scan berhasil diambil.", items, params.Meta(total))
}

func (h *Handler) Get(c *fiber.Ctx) error {
	item, err := h.service.Get(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Detail scan berhasil diambil.", item, nil)
}

func (h *Handler) Cancel(c *fiber.Ctx) error {
	actorID, ok := currentActorID(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	item, err := h.service.Cancel(c.UserContext(), c.Params("id"), actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Scan berhasil dibatalkan.", item, nil)
}

func currentActorID(c *fiber.Ctx) (uuid.UUID, bool) {
	identity, ok := httpprincipal.Get(c)
	if !ok {
		return uuid.Nil, false
	}
	return identity.User.ID, true
}
