package notification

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

func (h *Handler) ListChannels(c *fiber.Ctx) error {
	items, err := h.service.ListChannels(c.UserContext())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Daftar channel notifikasi berhasil diambil.", fiber.Map{"items": items}, nil)
}

func (h *Handler) CreateChannel(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	var req CreateChannelRequest
	if err := c.BodyParser(&req); err != nil {
		return apperror.BadRequest("Format JSON tidak valid.")
	}
	if details := h.validator.Struct(req); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data channel tidak valid.", details)
	}
	created, err := h.service.CreateChannel(c.UserContext(), req, p.User.ID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusCreated, "Channel notifikasi berhasil ditambahkan.", created, nil)
}

func (h *Handler) UpdateChannel(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	var req UpdateChannelRequest
	if err := c.BodyParser(&req); err != nil {
		return apperror.BadRequest("Format JSON tidak valid.")
	}
	if details := h.validator.Struct(req); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data channel tidak valid.", details)
	}
	updated, err := h.service.UpdateChannel(c.UserContext(), c.Params("id"), req, p.User.ID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Channel notifikasi berhasil diperbarui.", updated, nil)
}

func (h *Handler) DeleteChannel(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	if err := h.service.DeleteChannel(c.UserContext(), c.Params("id"), p.User.ID, c.IP()); err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Channel notifikasi berhasil dihapus.", fiber.Map{"deleted": true}, nil)
}

func (h *Handler) TestChannel(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	if err := h.service.SendTest(c.UserContext(), c.Params("id"), p.User.ID, c.IP()); err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Notifikasi tes berhasil dikirim.", fiber.Map{"delivered": true}, nil)
}

func (h *Handler) ListDeliveries(c *fiber.Ctx) error {
	items, err := h.service.ListDeliveries(c.UserContext(), 50)
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Riwayat pengiriman notifikasi berhasil diambil.", fiber.Map{"items": items}, nil)
}
