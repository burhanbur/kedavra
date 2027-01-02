package notification

import "github.com/gofiber/fiber/v2"

func RegisterRoutes(router fiber.Router, handler *Handler, authenticate fiber.Handler, requirePermission func(string) fiber.Handler) {
	if handler == nil {
		return
	}
	group := router.Group("/notifications", authenticate)
	group.Get("/channels", requirePermission("notifications.read"), handler.ListChannels)
	group.Post("/channels", requirePermission("notifications.manage"), handler.CreateChannel)
	group.Patch("/channels/:id", requirePermission("notifications.manage"), handler.UpdateChannel)
	group.Delete("/channels/:id", requirePermission("notifications.manage"), handler.DeleteChannel)
	group.Post("/channels/:id/test", requirePermission("notifications.manage"), handler.TestChannel)
	group.Get("/deliveries", requirePermission("notifications.read"), handler.ListDeliveries)
}
