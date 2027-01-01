package auth

import "github.com/gofiber/fiber/v2"

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler) {
	routes := api.Group("/auth")
	routes.Post("/login", handler.Login)
	routes.Post("/refresh", handler.Refresh)
	routes.Post("/logout", authenticate, handler.Logout)
	routes.Get("/me", authenticate, handler.Me)
}
