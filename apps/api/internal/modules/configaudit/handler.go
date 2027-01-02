package configaudit

import (
	"net/http"

	"github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
)

type Handler struct {
	service   *Service
	validator *sharedvalidation.Validator
}

func NewHandler(service *Service, validator *sharedvalidation.Validator) *Handler {
	return &Handler{service: service, validator: validator}
}

func (h *Handler) GetPlaybook(c *fiber.Ctx) error {
	pb, err := h.service.GetPlaybook(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Playbook hardening berhasil diambil.", pb, nil)
}

func (h *Handler) Audit(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	var req AuditRequest
	if err := c.BodyParser(&req); err != nil {
		return apperror.BadRequest("Format JSON tidak valid.")
	}
	if details := h.validator.Struct(req); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", details)
	}
	res, err := h.service.Audit(c.UserContext(), c.Params("id"), req, p.User.ID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Audit konfigurasi white-box selesai tanpa menyimpan secret mentah.", res, nil)
}
