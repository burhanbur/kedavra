package findingcollab

import (
	"fmt"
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

func unauthorizedError() error {
	return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
}

func (h *Handler) ListComments(c *fiber.Ctx) error {
	items, err := h.service.ListComments(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Daftar komentar temuan berhasil diambil.", fiber.Map{"items": items}, nil)
}

func (h *Handler) CreateComment(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return unauthorizedError()
	}
	var req CreateCommentRequest
	if err := c.BodyParser(&req); err != nil {
		return apperror.BadRequest("Format permintaan tidak valid.")
	}
	if details := h.validator.Struct(req); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", details)
	}
	created, err := h.service.CreateComment(c.UserContext(), c.Params("id"), req, p.User.ID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusCreated, "Komentar berhasil ditambahkan.", created, nil)
}

func (h *Handler) UpdateComment(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return unauthorizedError()
	}
	var req UpdateCommentRequest
	if err := c.BodyParser(&req); err != nil {
		return apperror.BadRequest("Format permintaan tidak valid.")
	}
	if details := h.validator.Struct(req); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", details)
	}
	updated, err := h.service.UpdateComment(c.UserContext(), c.Params("id"), c.Params("commentId"), req, p.User.ID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Komentar berhasil diperbarui.", updated, nil)
}

func (h *Handler) DeleteComment(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return unauthorizedError()
	}
	if err := h.service.DeleteComment(c.UserContext(), c.Params("id"), c.Params("commentId"), p.User.ID, c.IP()); err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Komentar berhasil dihapus.", fiber.Map{"deleted": true}, nil)
}

func (h *Handler) ListEvidences(c *fiber.Ctx) error {
	items, err := h.service.ListEvidences(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Daftar bukti temuan berhasil diambil.", fiber.Map{"items": items}, nil)
}

func (h *Handler) UploadEvidence(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return unauthorizedError()
	}
	form, err := c.MultipartForm()
	if err != nil {
		return apperror.BadRequest("Format multipart upload tidak valid.")
	}
	files := form.File["file"]
	if len(files) == 0 {
		return apperror.BadRequest("File bukti wajib diunggah.")
	}
	if len(files) > 1 {
		return apperror.BadRequest("Hanya satu file yang dapat diunggah per permintaan.")
	}
	created, err := h.service.UploadEvidence(c.UserContext(), c.Params("id"), files[0], p.User.ID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusCreated, "Bukti PoC berhasil diunggah.", created, nil)
}

func (h *Handler) DownloadEvidence(c *fiber.Ctx) error {
	dl, err := h.service.OpenEvidenceDownload(c.UserContext(), c.Params("id"), c.Params("evidenceId"))
	if err != nil {
		return err
	}
	contentType := dl.MimeType
	if contentType == "text/plain" {
		contentType = "text/plain; charset=utf-8"
	}
	c.Set("Content-Type", contentType)
	c.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, dl.OriginalName))
	c.Set("X-Content-Type-Options", "nosniff")
	c.Set("Cache-Control", "private, no-store")
	c.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	return c.Status(http.StatusOK).SendStream(dl.Reader, int(dl.SizeBytes))
}

func (h *Handler) DeleteEvidence(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return unauthorizedError()
	}
	if err := h.service.DeleteEvidence(c.UserContext(), c.Params("id"), c.Params("evidenceId"), p.User.ID, c.IP()); err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Bukti berhasil dihapus.", fiber.Map{"deleted": true}, nil)
}
