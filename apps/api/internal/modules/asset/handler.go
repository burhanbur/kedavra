package asset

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

func (h *Handler) List(c *fiber.Ctx) error {
	params, err := pagination.Parse(c.Query("page"), c.Query("per_page"))
	if err != nil {
		return apperror.BadRequest(err.Error())
	}
	filter := ListFilter{
		Search:             c.Query("search"),
		Environment:        c.Query("environment"),
		AppStack:           c.Query("app_stack"),
		VerificationStatus: c.Query("verification_status"),
	}
	items, total, err := h.service.List(c.UserContext(), params, filter)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Data website berhasil diambil.", items, params.Meta(total))
}

func (h *Handler) Get(c *fiber.Ctx) error {
	item, err := h.service.Get(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Detail website berhasil diambil.", item, nil)
}

func (h *Handler) Create(c *fiber.Ctx) error {
	var req CreateRequest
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
	created, err := h.service.Create(c.UserContext(), req, actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusCreated, "Website berhasil ditambahkan.", created, nil)
}

func (h *Handler) Update(c *fiber.Ctx) error {
	var req UpdateRequest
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
	updated, err := h.service.Update(c.UserContext(), c.Params("id"), req, actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Website berhasil diperbarui.", updated, nil)
}

func (h *Handler) Delete(c *fiber.Ctx) error {
	actorID, ok := currentActorID(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	if err := h.service.Delete(c.UserContext(), c.Params("id"), actorID, c.IP()); err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Website berhasil dihapus.", nil, nil)
}

func (h *Handler) ApproveActiveScan(c *fiber.Ctx) error {
	actorID, ok := currentActorID(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	updated, err := h.service.ApproveActiveScan(c.UserContext(), c.Params("id"), actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Persetujuan tertulis scan aktif berhasil dicatat.", updated, nil)
}

func (h *Handler) RevokeActiveScan(c *fiber.Ctx) error {
	actorID, ok := currentActorID(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	updated, err := h.service.RevokeActiveScan(c.UserContext(), c.Params("id"), actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Persetujuan scan aktif berhasil dicabut.", updated, nil)
}

func currentActorID(c *fiber.Ctx) (uuid.UUID, bool) {
	identity, ok := httpprincipal.Get(c)
	if !ok {
		return uuid.Nil, false
	}
	return identity.User.ID, true
}
