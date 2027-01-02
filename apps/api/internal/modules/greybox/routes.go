package greybox

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	group := api.Group("/assets/:id/greybox-profiles", authenticate)
	group.Get("/", require("greybox.manage"), handler.ListByAsset)
	group.Post("/", require("greybox.manage"), handler.Create)
	group.Patch("/:profileId", require("greybox.manage"), handler.Update)
	group.Delete("/:profileId", require("greybox.manage"), handler.Delete)
}
