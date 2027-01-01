package auth

import (
	"net/http"

	httpprincipal "github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
)

// Handler maps authentication HTTP requests to the service.
type Handler struct {
	service   *Service
	validator *sharedvalidation.Validator
}

func NewHandler(service *Service, validator *sharedvalidation.Validator) *Handler {
	return &Handler{service: service, validator: validator}
}

func (h *Handler) Login(c *fiber.Ctx) error {
	var request LoginRequest
	if err := c.BodyParser(&request); err != nil {
		return apperror.BadRequest("Format JSON tidak valid.")
	}
	if details := h.validator.Struct(request); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", details)
	}

	result, err := h.service.Login(c.UserContext(), request)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Login berhasil.", result, nil)
}

func (h *Handler) Refresh(c *fiber.Ctx) error {
	var request RefreshRequest
	if err := c.BodyParser(&request); err != nil {
		return apperror.BadRequest("Format JSON tidak valid.")
	}
	if details := h.validator.Struct(request); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", details)
	}

	result, err := h.service.Refresh(c.UserContext(), request.RefreshToken)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Token berhasil diperbarui.", result, nil)
}

func (h *Handler) Logout(c *fiber.Ctx) error {
	identity, ok := httpprincipal.Get(c)
	if !ok {
		return unauthorized()
	}
	if err := h.service.Logout(c.UserContext(), identity.User.ID.String(), identity.SessionID); err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Logout berhasil.", nil, nil)
}

func (h *Handler) Me(c *fiber.Ctx) error {
	identity, ok := httpprincipal.Get(c)
	if !ok {
		return unauthorized()
	}
	return response.Success(c, http.StatusOK, "Data pengguna berhasil diambil.", newUserResponse(identity.User), nil)
}
