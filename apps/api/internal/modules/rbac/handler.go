package rbac

import (
	"net/http"

	httpprincipal "github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/pagination"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	sharedvalidation "github.com/bmafazi/kedavra/apps/api/internal/shared/validation"
	"github.com/gofiber/fiber/v2"
)

const (
	invalidJSONMessage = "Format JSON tidak valid."
	invalidDataMessage = "Data tidak valid."
)

// Handler maps RBAC management requests to the service.
type Handler struct {
	service   *Service
	validator *sharedvalidation.Validator
}

func NewHandler(service *Service, validator *sharedvalidation.Validator) *Handler {
	return &Handler{service: service, validator: validator}
}

func (h *Handler) ListRoles(c *fiber.Ctx) error {
	params, err := pagination.Parse(c.Query("page"), c.Query("per_page"))
	if err != nil {
		return apperror.BadRequest(err.Error())
	}
	result, total, err := h.service.ListRoles(c.UserContext(), params, c.Query("search"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Data role berhasil diambil.", result, params.Meta(total))
}

func (h *Handler) CreateRole(c *fiber.Ctx) error {
	var request CreateRoleRequest
	if err := c.BodyParser(&request); err != nil {
		return apperror.BadRequest(invalidJSONMessage)
	}
	if details := h.validator.Struct(request); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, invalidDataMessage, details)
	}
	result, err := h.service.CreateRole(c.UserContext(), request)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusCreated, "Role berhasil dibuat.", result, nil)
}

func (h *Handler) UpdateRole(c *fiber.Ctx) error {
	var request UpdateRoleRequest
	if err := c.BodyParser(&request); err != nil {
		return apperror.BadRequest(invalidJSONMessage)
	}
	if details := h.validator.Struct(request); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, invalidDataMessage, details)
	}
	result, err := h.service.UpdateRole(c.UserContext(), c.Params("id"), request)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Role berhasil diperbarui.", result, nil)
}

func (h *Handler) DeleteRole(c *fiber.Ctx) error {
	if err := h.service.DeleteRole(c.UserContext(), c.Params("id")); err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Role berhasil dihapus.", nil, nil)
}

func (h *Handler) ListPermissions(c *fiber.Ctx) error {
	params, err := pagination.Parse(c.Query("page"), c.Query("per_page"))
	if err != nil {
		return apperror.BadRequest(err.Error())
	}
	result, total, err := h.service.ListPermissions(c.UserContext(), params, c.Query("search"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Data permission berhasil diambil.", result, params.Meta(total))
}

func (h *Handler) ListUserRoles(c *fiber.Ctx) error {
	result, err := h.service.ListUserRoles(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Role pengguna berhasil diambil.", result, nil)
}

func (h *Handler) ListRolePermissions(c *fiber.Ctx) error {
	result, err := h.service.ListRolePermissions(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Permission role berhasil diambil.", result, nil)
}

func (h *Handler) AssignUserRoles(c *fiber.Ctx) error {
	request, actorID, err := h.assignmentRequest(c)
	if err != nil {
		return err
	}
	if err := h.service.AssignUserRoles(c.UserContext(), c.Params("id"), request, actorID); err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Role pengguna berhasil diperbarui.", nil, nil)
}

func (h *Handler) AssignRolePermissions(c *fiber.Ctx) error {
	request, actorID, err := h.assignmentRequest(c)
	if err != nil {
		return err
	}
	if err := h.service.AssignRolePermissions(c.UserContext(), c.Params("id"), request, actorID); err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Permission role berhasil diperbarui.", nil, nil)
}

func (h *Handler) assignmentRequest(c *fiber.Ctx) (AssignmentRequest, string, error) {
	var request AssignmentRequest
	if err := c.BodyParser(&request); err != nil {
		return request, "", apperror.BadRequest(invalidJSONMessage)
	}
	if details := h.validator.Struct(request); details != nil {
		return request, "", apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, invalidDataMessage, details)
	}
	identity, ok := httpprincipal.Get(c)
	if !ok {
		return request, "", apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi tidak valid.", nil)
	}
	return request, identity.User.ID.String(), nil
}
