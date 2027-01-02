package assessment

import (
	"net/http"

	httpprincipal "github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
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

func (h *Handler) ListTemplates(c *fiber.Ctx) error {
	rows, err := h.service.ListTemplates(c.UserContext(), c.Query("framework"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Template checklist berhasil diambil.", rows, nil)
}

func (h *Handler) ListByAsset(c *fiber.Ctx) error {
	rows, err := h.service.ListByAsset(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Daftar assessment berhasil diambil.", rows, nil)
}

func (h *Handler) Create(c *fiber.Ctx) error {
	var req CreateAssessmentInput
	if len(c.Body()) > 0 {
		if err := c.BodyParser(&req); err != nil {
			return apperror.BadRequest("Format JSON tidak valid.")
		}
	}
	if details := h.validator.Struct(req); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", details)
	}
	actorID, ok := currentActorID(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	detail, err := h.service.Create(c.UserContext(), c.Params("id"), req, actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusCreated, "Assessment OWASP berhasil dibuat.", detail, nil)
}

func (h *Handler) Get(c *fiber.Ctx) error {
	detail, err := h.service.GetDetail(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Detail assessment berhasil diambil.", detail, nil)
}

func (h *Handler) Update(c *fiber.Ctx) error {
	var req UpdateAssessmentInput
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
	detail, err := h.service.Update(c.UserContext(), c.Params("id"), req, actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Assessment berhasil diperbarui.", detail, nil)
}

func (h *Handler) Delete(c *fiber.Ctx) error {
	actorID, ok := currentActorID(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	if err := h.service.Delete(c.UserContext(), c.Params("id"), actorID, c.IP()); err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Assessment berhasil dihapus.", nil, nil)
}

func (h *Handler) UpdateItem(c *fiber.Ctx) error {
	var req UpdateItemInput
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
	item, err := h.service.UpdateItem(c.UserContext(), c.Params("id"), c.Params("itemId"), req, actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Status item checklist diperbarui.", item, nil)
}

func (h *Handler) PromoteItem(c *fiber.Ctx) error {
	actorID, ok := currentActorID(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	res, err := h.service.PromoteItem(c.UserContext(), c.Params("id"), c.Params("itemId"), actorID, c.IP())
	if err != nil {
		return err
	}
	status := http.StatusOK
	msg := "Item checklist sudah tertaut ke temuan manual."
	if res.Created {
		status = http.StatusCreated
		msg = "Item gagal berhasil dipromosikan menjadi temuan manual."
	}
	return response.Success(c, status, msg, res, nil)
}

func (h *Handler) GetAssetCoverage(c *fiber.Ctx) error {
	cov, err := h.service.GetAssetCoverage(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Cakupan OWASP Top 10:2025 berhasil diambil.", cov, nil)
}

func currentActorID(c *fiber.Ctx) (uuid.UUID, bool) {
	identity, ok := httpprincipal.Get(c)
	if !ok {
		return uuid.Nil, false
	}
	return identity.User.ID, true
}
