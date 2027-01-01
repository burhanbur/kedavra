package principal

import (
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/gofiber/fiber/v2"
)

const localKey = "auth_principal"

// Principal is the authenticated identity attached to one request.
type Principal struct {
	User      user.User
	SessionID string
	TokenID   string
}

func Set(c *fiber.Ctx, value Principal) {
	c.Locals(localKey, value)
}

func Get(c *fiber.Ctx) (Principal, bool) {
	value, ok := c.Locals(localKey).(Principal)
	return value, ok
}
