package auditlog

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	auditLogs := api.Group("/audit-logs", authenticate)
	auditLogs.Get("/", require("audit_logs.read"), handler.List)
}
