package findingcollab

import "github.com/gofiber/fiber/v2"

type permissionMiddleware func(permissionCode string) fiber.Handler

func RegisterRoutes(api fiber.Router, handler *Handler, authenticate fiber.Handler, require permissionMiddleware) {
	comments := api.Group("/findings/:id/comments", authenticate)
	comments.Get("/", require("findings.read"), handler.ListComments)
	comments.Post("/", require("findings.comment"), handler.CreateComment)
	comments.Patch("/:commentId", require("findings.comment"), handler.UpdateComment)
	comments.Delete("/:commentId", require("findings.comment"), handler.DeleteComment)

	evidences := api.Group("/findings/:id/evidences", authenticate)
	evidences.Get("/", require("findings.read"), handler.ListEvidences)
	evidences.Post("/", require("findings.comment"), handler.UploadEvidence)
	evidences.Get("/:evidenceId/download", require("findings.read"), handler.DownloadEvidence)
	evidences.Delete("/:evidenceId", require("findings.comment"), handler.DeleteEvidence)
}
