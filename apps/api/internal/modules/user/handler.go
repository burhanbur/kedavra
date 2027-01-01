package user

import (
	"net/http"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
)

// Handler maps user management requests to the service.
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
	result, total, err := h.service.List(c.UserContext(), params, c.Query("search"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Data pengguna berhasil diambil.", result, params.Meta(total))
}

func (h *Handler) Get(c *fiber.Ctx) error {
	result, err := h.service.Get(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Data pengguna berhasil diambil.", result, nil)
}

func (h *Handler) Create(c *fiber.Ctx) error {
	var request CreateRequest
	if err := c.BodyParser(&request); err != nil {
		return apperror.BadRequest("Format JSON tidak valid.")
	}
	if details := h.validator.Struct(request); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", details)
	}
	result, err := h.service.Create(c.UserContext(), request)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusCreated, "Pengguna berhasil dibuat.", result, nil)
}

func (h *Handler) Update(c *fiber.Ctx) error {
	var request UpdateRequest
	if err := c.BodyParser(&request); err != nil {
		return apperror.BadRequest("Format JSON tidak valid.")
	}
	if details := h.validator.Struct(request); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", details)
	}
	result, err := h.service.Update(c.UserContext(), c.Params("id"), request)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Pengguna berhasil diperbarui.", result, nil)
}

func (h *Handler) Delete(c *fiber.Ctx) error {
	if err := h.service.Delete(c.UserContext(), c.Params("id")); err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Pengguna berhasil dihapus.", nil, nil)
}
