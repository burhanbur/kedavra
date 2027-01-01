package http

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/bmafazi/kedavra/apps/api/internal/shared/response"
	"github.com/gofiber/fiber/v2"
)

func ErrorHandler(logger *slog.Logger) fiber.ErrorHandler {
	return func(c *fiber.Ctx, err error) error {
		if appErr, ok := apperror.As(err); ok {
			if appErr.Status >= http.StatusInternalServerError {
				logger.Error("request failed",
					"request_id", response.RequestID(c),
					"error", appErr.Error(),
				)
			}
			return response.Failure(c, appErr.Status, appErr.Message, appErr.Code, appErr.Details)
		}

		var fiberErr *fiber.Error
		if errors.As(err, &fiberErr) {
			switch fiberErr.Code {
			case http.StatusNotFound:
				return response.Failure(c, fiberErr.Code, "Endpoint tidak ditemukan.", apperror.CodeNotFound, nil)
			case http.StatusMethodNotAllowed:
				return response.Failure(c, fiberErr.Code, "Metode HTTP tidak diizinkan.", "METHOD_NOT_ALLOWED", nil)
			case http.StatusRequestEntityTooLarge:
				return response.Failure(c, fiberErr.Code, "Ukuran request terlalu besar.", "PAYLOAD_TOO_LARGE", nil)
			default:
				if fiberErr.Code < http.StatusInternalServerError {
					return response.Failure(c, fiberErr.Code, "Request tidak dapat diproses.", apperror.CodeBadRequest, nil)
				}
			}
		}

		logger.Error("unexpected request error",
			"request_id", response.RequestID(c),
			"error", err.Error(),
		)
		return response.Failure(c, http.StatusInternalServerError, "Terjadi kesalahan pada server.", apperror.CodeInternal, nil)
	}
}
