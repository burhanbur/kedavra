package response

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
)

func TestSuccessEnvelope(t *testing.T) {
	app := fiber.New()
	app.Get("/", func(c *fiber.Ctx) error {
		SetRequestID(c, "request-1")
		return Success(c, fiber.StatusOK, "Berhasil.", fiber.Map{"id": "1"}, nil)
	})

	result, err := app.Test(httptest.NewRequest("GET", "/", nil))
	if err != nil {
		t.Fatalf("app.Test() error = %v", err)
	}
	defer result.Body.Close()

	var body Envelope
	if err := json.NewDecoder(result.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !body.Success || body.RequestID != "request-1" || body.Error != nil {
		t.Fatalf("unexpected envelope: %#v", body)
	}
}
