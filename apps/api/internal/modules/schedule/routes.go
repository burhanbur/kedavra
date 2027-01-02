package schedule

import "github.com/gofiber/fiber/v2"

func RegisterRoutes(router fiber.Router, handler *Handler, authenticate fiber.Handler, requirePermission func(string) fiber.Handler) {
	if handler == nil {
		return
	}
	group := router.Group("/assets/:id/schedules", authenticate)
	group.Get("/", requirePermission("schedules.read"), handler.List)
	group.Post("/", requirePermission("schedules.manage"), handler.Create)
	group.Patch("/:scheduleId", requirePermission("schedules.manage"), handler.Update)
	group.Delete("/:scheduleId", requirePermission("schedules.manage"), handler.Delete)
}
