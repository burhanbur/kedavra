package validation

import "testing"

type loginRequest struct {
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required,min=8"`
}

func TestStructMapsValidationMessages(t *testing.T) {
	validator := New()
	details := validator.Struct(loginRequest{Email: "invalid", Password: "short"})

	if len(details["email"]) != 1 {
		t.Fatalf("email errors = %#v", details["email"])
	}
	if len(details["password"]) != 1 {
		t.Fatalf("password errors = %#v", details["password"])
	}
}
