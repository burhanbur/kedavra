package validation

import (
	"reflect"
	"strings"

	validator "github.com/go-playground/validator/v10"
)

// Validator validates request DTOs and maps failures to client-safe messages.
type Validator struct {
	validate *validator.Validate
}

func New() *Validator {
	instance := validator.New()
	instance.RegisterTagNameFunc(func(field reflect.StructField) string {
		name := strings.SplitN(field.Tag.Get("json"), ",", 2)[0]
		if name == "-" {
			return ""
		}
		return name
	})
	return &Validator{validate: instance}
}

func (v *Validator) Struct(value any) map[string][]string {
	err := v.validate.Struct(value)
	if err == nil {
		return nil
	}

	details := make(map[string][]string)
	validationErrors, ok := err.(validator.ValidationErrors)
	if !ok {
		details["request"] = []string{"Data tidak valid."}
		return details
	}

	for _, fieldError := range validationErrors {
		field := fieldError.Field()
		details[field] = append(details[field], message(field, fieldError.Tag(), fieldError.Param()))
	}
	return details
}

func message(field, tag, parameter string) string {
	switch tag {
	case "required":
		return field + " wajib diisi."
	case "email":
		return field + " harus berupa alamat email yang valid."
	case "min":
		return field + " minimal " + parameter + " karakter."
	case "max":
		return field + " maksimal " + parameter + " karakter."
	default:
		return field + " tidak valid."
	}
}
