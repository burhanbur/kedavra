package user

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	routes := api.Group("/users", authenticate)
	routes.Get("/", require("users.read"), handler.List)
	routes.Get("/:id", require("users.read"), handler.Get)
	routes.Post("/", require("users.create"), handler.Create)
	routes.Patch("/:id", require("users.update"), handler.Update)
	routes.Delete("/:id", require("users.delete"), handler.Delete)
}
