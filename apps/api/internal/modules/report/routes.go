package report

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	reports := api.Group("/assets/:id/reports", authenticate)
	reports.Get("/", require("reports.read"), handler.ListByAsset)
	reports.Post("/", require("reports.generate"), handler.Generate)
	reports.Get("/:reportId/download", require("reports.read"), handler.Download)
}
