package rbac

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	roles := api.Group("/roles", authenticate)
	roles.Get("/", require("roles.read"), handler.ListRoles)
	roles.Post("/", require("roles.create"), handler.CreateRole)
	roles.Patch("/:id", require("roles.update"), handler.UpdateRole)
	roles.Delete("/:id", require("roles.delete"), handler.DeleteRole)
	roles.Get("/:id/permissions", require("permissions.read"), handler.ListRolePermissions)
	roles.Put("/:id/permissions", require("permissions.assign"), handler.AssignRolePermissions)

	permissions := api.Group("/permissions", authenticate)
	permissions.Get("/", require("permissions.read"), handler.ListPermissions)

	users := api.Group("/users", authenticate)
	users.Get("/:id/roles", require("roles.read"), handler.ListUserRoles)
	users.Put("/:id/roles", require("roles.assign"), handler.AssignUserRoles)
}
