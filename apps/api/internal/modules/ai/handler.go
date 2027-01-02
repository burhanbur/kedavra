package ai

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

func (h *Handler) RequestForFinding(c *fiber.Ctx) error {
	var req RequestAnalysisInput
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
	row, err := h.service.RequestForFinding(c.UserContext(), c.Params("id"), req, actorID, c.IP())
	if err != nil {
		return err
	}
	if row.Status == StatusSkipped {
		return response.Success(c, http.StatusOK, "AI lokal sedang nonaktif, anotasi dilewati.", row, nil)
	}
	return response.Success(c, http.StatusAccepted, "Analisis AI berhasil dimasukkan ke antrean.", row, nil)
}

func (h *Handler) RequestForScan(c *fiber.Ctx) error {
	var req RequestAnalysisInput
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
	row, err := h.service.RequestForScan(c.UserContext(), c.Params("id"), req, actorID, c.IP())
	if err != nil {
		return err
	}
	if row.Status == StatusSkipped {
		return response.Success(c, http.StatusOK, "AI lokal sedang nonaktif, anotasi dilewati.", row, nil)
	}
	return response.Success(c, http.StatusAccepted, "Analisis AI berhasil dimasukkan ke antrean.", row, nil)
}

func (h *Handler) ListByFinding(c *fiber.Ctx) error {
	rows, err := h.service.ListByFinding(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Daftar analisis AI berhasil diambil.", rows, nil)
}

func (h *Handler) ListByScanRun(c *fiber.Ctx) error {
	rows, err := h.service.ListByScanRun(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Daftar analisis AI berhasil diambil.", rows, nil)
}

func (h *Handler) Get(c *fiber.Ctx) error {
	row, err := h.service.Get(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Detail analisis AI berhasil diambil.", row, nil)
}

func currentActorID(c *fiber.Ctx) (uuid.UUID, bool) {
	identity, ok := httpprincipal.Get(c)
	if !ok {
		return uuid.Nil, false
	}
	return identity.User.ID, true
}
