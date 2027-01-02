package ai

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	findings := api.Group("/findings", authenticate)
	findings.Get("/:id/ai-analyses", require("ai.read"), handler.ListByFinding)
	findings.Post("/:id/ai-analyses", require("ai.analyze"), handler.RequestForFinding)

	scans := api.Group("/scans", authenticate)
	scans.Get("/:id/ai-analyses", require("ai.read"), handler.ListByScanRun)
	scans.Post("/:id/ai-analyses", require("ai.analyze"), handler.RequestForScan)

	analyses := api.Group("/ai-analyses", authenticate)
	analyses.Get("/:id", require("ai.read"), handler.Get)
}
