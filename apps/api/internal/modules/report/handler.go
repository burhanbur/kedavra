package report

import (
	"fmt"
	"io"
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

func (h *Handler) ListByAsset(c *fiber.Ctx) error {
	items, err := h.service.ListByAsset(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Daftar laporan berhasil diambil.", fiber.Map{"items": items}, nil)
}

func (h *Handler) Generate(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	var req GenerateReportRequest
	if err := c.BodyParser(&req); err != nil {
		return apperror.BadRequest("Format JSON tidak valid.")
	}
	if details := h.validator.Struct(req); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", details)
	}
	created, err := h.service.Generate(c.UserContext(), c.Params("id"), req, p.User.ID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusCreated, "Laporan keamanan berhasil dibuat.", created, nil)
}

func (h *Handler) Download(c *fiber.Ctx) error {
	dl, err := h.service.OpenDownload(c.UserContext(), c.Params("id"), c.Params("reportId"))
	if err != nil {
		return err
	}
	defer dl.Reader.Close()
	data, err := io.ReadAll(dl.Reader)
	if err != nil {
		return apperror.Internal(err)
	}
	c.Set("Content-Type", dl.ContentType)
	c.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, dl.Filename))
	c.Set("X-Content-Type-Options", "nosniff")
	c.Set("Cache-Control", "private, no-store")
	c.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	return c.Status(http.StatusOK).Send(data)
}
