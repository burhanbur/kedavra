package dependency

import (
	"net/http"

	"github.com/bmafazi/kedavra/apps/api/internal/http/principal"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	"github.com/gofiber/fiber/v2"
)

type Handler struct {
	service *Service
}

func NewHandler(service *Service) *Handler {
	return &Handler{service: service}
}

func (h *Handler) ListByAsset(c *fiber.Ctx) error {
	items, err := h.service.ListByAsset(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Riwayat audit dependency berhasil diambil.", fiber.Map{"items": items}, nil)
}

func (h *Handler) UploadAndScan(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	form, err := c.MultipartForm()
	if err != nil {
		return apperror.BadRequest("Format multipart upload tidak valid.")
	}
	files := form.File["file"]
	if len(files) == 0 {
		return apperror.BadRequest("File manifest lockfile wajib diunggah.")
	}
	if len(files) > 1 {
		return apperror.BadRequest("Hanya satu manifest yang dapat diunggah per permintaan.")
	}
	res, err := h.service.ScanManifest(c.UserContext(), c.Params("id"), files[0], p.User.ID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusCreated, "Audit dependency selesai diproses.", res, nil)
}
