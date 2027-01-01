package verification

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

func (h *Handler) List(c *fiber.Ctx) error {
	items, err := h.service.List(c.UserContext(), c.Params("id"))
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusOK, "Riwayat verifikasi berhasil diambil.", items, nil)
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
	created, err := h.service.CreateChallenge(c.UserContext(), c.Params("id"), req, actorID, c.IP())
	if err != nil {
		return err
	}
	return response.Success(c, http.StatusCreated, "Kode verifikasi berhasil dibuat.", created, nil)
}

func (h *Handler) Check(c *fiber.Ctx) error {
	actorID, ok := currentActorID(c)
	if !ok {
		return apperror.New(http.StatusUnauthorized, apperror.CodeUnauthorized, "Autentikasi diperlukan atau tidak valid.", nil)
	}
	result, err := h.service.Check(c.UserContext(), c.Params("id"), c.Params("verificationId"), actorID, c.IP())
	if err != nil {
		return err
	}
	message := "Pemeriksaan verifikasi selesai."
	if result.Status == StatusVerified {
		message = "Kepemilikan domain berhasil diverifikasi."
	}
	return response.Success(c, http.StatusOK, message, result, nil)
}

func currentActorID(c *fiber.Ctx) (uuid.UUID, bool) {
	identity, ok := httpprincipal.Get(c)
	if !ok {
		return uuid.Nil, false
	}
	return identity.User.ID, true
}
