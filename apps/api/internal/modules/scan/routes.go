package scan

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	assetScans := api.Group("/assets/:id/scans", authenticate)
	assetScans.Get("/", require("scans.read"), handler.ListByAsset)
	assetScans.Post("/", require("scans.create"), handler.Trigger)

	scans := api.Group("/scans", authenticate)
	scans.Get("/:id", require("scans.read"), handler.Get)
	scans.Post("/:id/cancel", require("scans.cancel"), handler.Cancel)
}
