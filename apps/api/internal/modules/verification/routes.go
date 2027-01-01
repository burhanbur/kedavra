package verification

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	group := api.Group("/assets/:id/verifications", authenticate)
	group.Get("/", require("assets.read"), handler.List)
	group.Post("/", require("assets.verify"), handler.Create)
	group.Post("/:verificationId/check", require("assets.verify"), handler.Check)
}
