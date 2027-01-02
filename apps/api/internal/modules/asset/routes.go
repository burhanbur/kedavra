package asset

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	assets := api.Group("/assets", authenticate)
	assets.Get("/", require("assets.read"), handler.List)
	assets.Get("/:id", require("assets.read"), handler.Get)
	assets.Post("/", require("assets.create"), handler.Create)
	assets.Patch("/:id", require("assets.update"), handler.Update)
	assets.Delete("/:id", require("assets.delete"), handler.Delete)
	assets.Post("/:id/approve-active-scan", require("assets.approve_active"), handler.ApproveActiveScan)
	assets.Post("/:id/revoke-active-scan", require("assets.approve_active"), handler.RevokeActiveScan)
}
