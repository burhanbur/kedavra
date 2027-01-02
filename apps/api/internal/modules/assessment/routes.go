package assessment

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	templates := api.Group("/checklist-templates", authenticate)
	templates.Get("/", require("assessments.read"), handler.ListTemplates)

	assets := api.Group("/assets/:id", authenticate)
	assets.Get("/assessments", require("assessments.read"), handler.ListByAsset)
	assets.Post("/assessments", require("assessments.manage"), handler.Create)
	assets.Get("/owasp-coverage", require("assessments.read"), handler.GetAssetCoverage)

	assessments := api.Group("/assessments", authenticate)
	assessments.Get("/:id", require("assessments.read"), handler.Get)
	assessments.Patch("/:id", require("assessments.manage"), handler.Update)
	assessments.Delete("/:id", require("assessments.manage"), handler.Delete)
	assessments.Patch("/:id/items/:itemId", require("assessments.manage"), handler.UpdateItem)
	assessments.Post("/:id/items/:itemId/promote", require("assessments.manage"), handler.PromoteItem)
}
