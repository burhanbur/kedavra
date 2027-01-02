package whitebox

import (
	"encoding/json"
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

func (h *Handler) ListRepositories(c *fiber.Ctx) error {
	items, err := h.service.ListRepositories(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Daftar repository berhasil diambil.", fiber.Map{"items": items}, nil)
}

func (h *Handler) AddRepository(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	var req CreateRepositoryRequest
	if err := c.BodyParser(&req); err != nil {
		return apperror.BadRequest("Format JSON tidak valid.")
	}
	if details := h.validator.Struct(req); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", details)
	}
	created, err := h.service.AddRepository(c.UserContext(), c.Params("id"), req, p.User.ID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusCreated, "Repository read-only berhasil dihubungkan.", created, nil)
}

func (h *Handler) DeleteRepository(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	if err := h.service.DeleteRepository(c.UserContext(), c.Params("id"), c.Params("repoId"), p.User.ID, c.IP()); err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Repository berhasil dihapus.", fiber.Map{"deleted": true}, nil)
}

func (h *Handler) ListScans(c *fiber.Ctx) error {
	items, err := h.service.ListScans(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Riwayat scan SAST white-box berhasil diambil.", fiber.Map{"items": items}, nil)
}

func (h *Handler) ScanZip(c *fiber.Ctx) error {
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
		return apperror.BadRequest("File ZIP source code wajib diunggah.")
	}
	if len(files) > 1 {
		return apperror.BadRequest("Hanya satu arsip ZIP yang dapat diunggah per permintaan.")
	}
	res, err := h.service.ScanZipUpload(c.UserContext(), c.Params("id"), files[0], p.User.ID, c.IP())
	if err != nil {
		return err
	}
	var summary struct {
		WorkspacePurged bool `json:"workspace_purged"`
	}
	_ = json.Unmarshal(res.SummaryJSON, &summary)
	msg := "Scan SAST & secret selesai; workspace dan ZIP langsung dihapus."
	switch {
	case res.Status == "failed" && summary.WorkspacePurged:
		msg = "Scan SAST gagal diproses; workspace sementara telah dihapus."
	case res.Status == "failed" && !summary.WorkspacePurged:
		msg = "Scan SAST gagal diproses dan pembersihan workspace sementara gagal."
	case !summary.WorkspacePurged:
		msg = "Scan SAST & secret selesai, namun pembersihan workspace sementara gagal dan perlu diperiksa."
	}
	return response.Success(c, http.StatusCreated, msg, res, nil)
}

func (h *Handler) AnalyzeLogs(c *fiber.Ctx) error {
	p, ok := principal.Get(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	var req LogAuditRequest
	if err := c.BodyParser(&req); err != nil {
		return apperror.BadRequest("Format JSON tidak valid.")
	}
	if details := h.validator.Struct(req); details != nil {
		return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, "Data tidak valid.", details)
	}
	res, err := h.service.AnalyzeLogUpload(c.UserContext(), c.Params("id"), req, p.User.ID, c.IP())
	if err != nil {
		return err
	}
	msg := "Analisis log selesai; log mentah tidak pernah disimpan."
	if res.Status == "failed" {
		msg = "Analisis log gagal diproses; tidak ada log mentah yang disimpan."
	}
	return response.Success(c, http.StatusCreated, msg, res, nil)
}
