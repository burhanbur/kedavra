package dependency

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	deps := api.Group("/assets/:id/dependencies", authenticate)
	deps.Get("/scans", require("whitebox.read"), handler.ListByAsset)
	deps.Post("/scans", require("dependencies.scan"), handler.UploadAndScan)
}
