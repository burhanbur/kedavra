// Package storage provides private local file uploads for multipart forms.
package storage

import (
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
	"github.com/google/uuid"
)

// Local stores files under a private directory. It does not expose HTTP routes.
type Local struct {
	directory string
	maxBytes  int64
	allowed   map[string]string
}

// File describes a stored upload. Key is a relative storage identifier, not a URL.
type File struct {
	Key         string `json:"key"`
	ContentType string `json:"content_type"`
	Size        int64  `json:"size"`
}

// NewLocal creates a private storage directory and a reusable upload service.
// Allowed types are explicitly chosen per use case, e.g. image/jpeg and image/png.
func NewLocal(directory string, maxBytes int64, allowedTypes []string) (*Local, error) {
	if strings.TrimSpace(directory) == "" || maxBytes <= 0 || maxBytes == int64(^uint64(0)>>1) || len(allowedTypes) == 0 {
		return nil, fmt.Errorf("invalid local storage configuration")
	}
	extensions := map[string]string{
		"image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp", "application/pdf": ".pdf",
	}
	allowed := make(map[string]string, len(allowedTypes))
	for _, contentType := range allowedTypes {
		extension, ok := extensions[contentType]
		if !ok {
			return nil, fmt.Errorf("unsupported upload content type: %s", contentType)
		}
		allowed[contentType] = extension
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, fmt.Errorf("create storage directory: %w", err)
	}
	return &Local{directory: directory, maxBytes: maxBytes, allowed: allowed}, nil
}

// Save validates and streams a multipart upload to disk. Client filenames and
// Content-Type headers are not trusted. Partial writes are removed on failure.
func (s *Local) Save(ctx context.Context, header *multipart.FileHeader) (File, error) {
	if err := ctx.Err(); err != nil {
		return File{}, err
	}
	if header == nil || header.Size <= 0 {
		return File{}, invalid("File wajib diisi.")
	}
	if header.Size > s.maxBytes {
		return File{}, invalid("Ukuran file melebihi batas yang diizinkan.")
	}
	source, err := header.Open()
	if err != nil {
		return File{}, apperror.Internal(fmt.Errorf("open upload: %w", err))
	}
	defer source.Close()

	contentType, extension, err := s.detectType(source)
	if err != nil {
		return File{}, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return File{}, apperror.Internal(fmt.Errorf("generate upload key: %w", err))
	}
	key := id.String() + extension
	root, err := os.OpenRoot(s.directory)
	if err != nil {
		return File{}, apperror.Internal(fmt.Errorf("open storage directory: %w", err))
	}
	defer root.Close()
	destination, err := root.OpenFile(key, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return File{}, apperror.Internal(fmt.Errorf("create upload: %w", err))
	}
	stored := false
	defer func() {
		_ = destination.Close()
		if !stored {
			_ = root.Remove(key)
		}
	}()
	size, err := io.Copy(destination, io.LimitReader(contextReader{ctx, source}, s.maxBytes+1))
	if err != nil {
		return File{}, apperror.Internal(fmt.Errorf("write upload: %w", err))
	}
	if size > s.maxBytes {
		return File{}, invalid("Ukuran file melebihi batas yang diizinkan.")
	}
	if err := ctx.Err(); err != nil {
		return File{}, err
	}
	if err := destination.Close(); err != nil {
		return File{}, apperror.Internal(fmt.Errorf("close upload: %w", err))
	}
	stored = true
	return File{Key: key, ContentType: contentType, Size: size}, nil
}

func (s *Local) detectType(source multipart.File) (string, string, error) {
	prefix := make([]byte, 512)
	n, err := io.ReadFull(source, prefix)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return "", "", apperror.Internal(fmt.Errorf("read upload: %w", err))
	}
	contentType := http.DetectContentType(prefix[:n])
	extension, ok := s.allowed[contentType]
	if !ok {
		return "", "", invalid("Jenis file tidak diizinkan.")
	}
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		return "", "", apperror.Internal(fmt.Errorf("rewind upload: %w", err))
	}
	return contentType, extension, nil
}

const invalidReferenceMessage = "Referensi file tidak valid."

// Delete removes a service-generated key, for example after a database write fails.
// Never accept a deletion key directly from a client without authorization.
func (s *Local) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	separator := strings.LastIndexByte(key, '.')
	if separator < 0 {
		return invalid(invalidReferenceMessage)
	}
	id, err := uuid.Parse(key[:separator])
	if err != nil || id.Version() != 7 || id.String() != key[:separator] {
		return invalid(invalidReferenceMessage)
	}
	validExtension := false
	for _, extension := range s.allowed {
		validExtension = validExtension || key[separator:] == extension
	}
	if !validExtension {
		return invalid(invalidReferenceMessage)
	}
	root, err := os.OpenRoot(s.directory)
	if err != nil {
		return apperror.Internal(fmt.Errorf("open storage directory: %w", err))
	}
	defer root.Close()
	if err := root.Remove(key); err != nil && !os.IsNotExist(err) {
		return apperror.Internal(fmt.Errorf("delete upload: %w", err))
	}
	return nil
}

func invalid(message string) error {
	return apperror.New(http.StatusUnprocessableEntity, apperror.CodeValidation, message, nil)
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}
