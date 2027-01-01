package response

import "github.com/gofiber/fiber/v2"

const requestIDLocal = "request_id"

// Envelope is the uniform response shape for every JSON endpoint.
type Envelope struct {
	Success   bool       `json:"success"`
	Message   string     `json:"message"`
	Data      any        `json:"data"`
	Meta      any        `json:"meta"`
	Error     *ErrorBody `json:"error"`
	RequestID string     `json:"request_id"`
}

type ErrorBody struct {
	Code    string `json:"code"`
	Details any    `json:"details"`
}

type PaginationMeta struct {
	Page       int   `json:"page"`
	PerPage    int   `json:"per_page"`
	Total      int64 `json:"total"`
	TotalPages int   `json:"total_pages"`
}

func Success(c *fiber.Ctx, status int, message string, data, meta any) error {
	return c.Status(status).JSON(Envelope{
		Success:   true,
		Message:   message,
		Data:      data,
		Meta:      meta,
		Error:     nil,
		RequestID: RequestID(c),
	})
}

func Failure(c *fiber.Ctx, status int, message, code string, details any) error {
	return c.Status(status).JSON(Envelope{
		Success: false,
		Message: message,
		Data:    nil,
		Meta:    nil,
		Error: &ErrorBody{
			Code:    code,
			Details: details,
		},
		RequestID: RequestID(c),
	})
}

func SetRequestID(c *fiber.Ctx, requestID string) {
	c.Locals(requestIDLocal, requestID)
}

func RequestID(c *fiber.Ctx) string {
	if value, ok := c.Locals(requestIDLocal).(string); ok {
		return value
	}
	return ""
}
