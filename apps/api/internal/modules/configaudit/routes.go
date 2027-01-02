package configaudit

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	grp := api.Group("/assets/:id/whitebox/config-audit", authenticate)
	grp.Get("/playbooks", require("whitebox.read"), handler.GetPlaybook)
	grp.Post("/", require("whitebox.manage"), handler.Audit)
}
