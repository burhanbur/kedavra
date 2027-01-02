package scan

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	assetScans := api.Group("/assets/:id/scans", authenticate)
	assetScans.Get("/", require("scans.read"), handler.ListByAsset)
	assetScans.Post("/", require("scans.create"), handler.Trigger)

	assetFindings := api.Group("/assets/:id/findings", authenticate)
	assetFindings.Get("/", require("findings.read"), handler.ListAssetFindings)

	assetTech := api.Group("/assets/:id/technologies", authenticate)
	assetTech.Get("/", require("assets.read"), handler.ListTechnologies)

	assetBaselines := api.Group("/assets/:id/baselines", authenticate)
	assetBaselines.Get("/", require("baselines.read"), handler.ListBaselines)
	assetBaselines.Post("/", require("baselines.manage"), handler.CreateBaseline)
	assetBaselines.Post("/:baselineId/approve", require("baselines.manage"), handler.ApproveBaseline)

	dashboard := api.Group("/dashboard", authenticate)
	dashboard.Get("/summary", require("assets.read"), require("findings.read"), handler.GetDashboardSummary)
	dashboard.Get("/trends", require("assets.read"), require("findings.read"), handler.GetDashboardTrends)

	scans := api.Group("/scans", authenticate)
	scans.Get("/:id", require("scans.read"), handler.Get)
	scans.Post("/:id/cancel", require("scans.cancel"), handler.Cancel)

	findings := api.Group("/findings", authenticate)
	findings.Get("/", require("findings.read"), handler.ListFindings)
	findings.Get("/:id", require("findings.read"), handler.GetFinding)
	findings.Patch("/:id/status", require("findings.update"), handler.UpdateFindingStatus)
	findings.Post("/:id/rescan", require("scans.create"), handler.RescanFinding)

	keywordRules := api.Group("/rules/keywords", authenticate)
	keywordRules.Get("/", require("rules.read"), handler.ListKeywordRules)
	keywordRules.Get("/:id", require("rules.read"), handler.GetKeywordRule)
	keywordRules.Post("/", require("rules.manage"), handler.CreateKeywordRule)
	keywordRules.Patch("/:id", require("rules.manage"), handler.UpdateKeywordRule)
	keywordRules.Delete("/:id", require("rules.manage"), handler.DeleteKeywordRule)
}
