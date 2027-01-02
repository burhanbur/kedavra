package whitebox

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	repos := api.Group("/assets/:id/repositories", authenticate)
	repos.Get("/", require("whitebox.read"), handler.ListRepositories)
	repos.Post("/", require("repositories.manage"), handler.AddRepository)
	repos.Delete("/:repoId", require("repositories.manage"), handler.DeleteRepository)

	scans := api.Group("/assets/:id/whitebox/scans", authenticate)
	scans.Get("/", require("whitebox.read"), handler.ListScans)
	scans.Post("/zip", require("whitebox.manage"), handler.ScanZip)
	scans.Post("/logs", require("whitebox.manage"), handler.AnalyzeLogs)
}
