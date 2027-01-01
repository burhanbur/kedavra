package storage

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"mime/multipart"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bmafazi/kedavra/apps/api/internal/shared/apperror"
)

func upload(t *testing.T, name string, data []byte) *multipart.FileHeader {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("photo", name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "/", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	if err := request.ParseMultipartForm(1024 * 1024); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = request.MultipartForm.RemoveAll() })
	return request.MultipartForm.File["photo"][0]
}

func TestLocalSaveAndDelete(t *testing.T) {
	var imageData bytes.Buffer
	if err := png.Encode(&imageData, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	service, err := NewLocal(directory, 1024, []string{"image/png"})
	if err != nil {
		t.Fatal(err)
	}
	file, err := service.Save(context.Background(), upload(t, "../../avatar.exe", imageData.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if file.ContentType != "image/png" || file.Size != int64(imageData.Len()) || !strings.HasSuffix(file.Key, ".png") {
		t.Fatalf("unexpected metadata: %+v", file)
	}
	data, err := os.ReadFile(filepath.Join(directory, file.Key))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, imageData.Bytes()) {
		t.Fatal("stored data differs")
	}
	info, err := os.Stat(filepath.Join(directory, file.Key))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("unsafe permissions: %v", info.Mode())
	}
	if err := service.Delete(context.Background(), file.Key); err != nil {
		t.Fatal(err)
	}
	if err := service.Delete(context.Background(), file.Key); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, file.Key)); !os.IsNotExist(err) {
		t.Fatalf("file not deleted: %v", err)
	}
}

func TestLocalRejectsInvalidUploads(t *testing.T) {
	tests := []struct {
		name   string
		header func(*testing.T) *multipart.FileHeader
	}{
		{"missing", func(t *testing.T) *multipart.FileHeader { return nil }},
		{"empty", func(t *testing.T) *multipart.FileHeader { return upload(t, "empty.png", nil) }},
		{"spoofed extension", func(t *testing.T) *multipart.FileHeader { return upload(t, "photo.png", []byte("not an image")) }},
		{"oversized", func(t *testing.T) *multipart.FileHeader {
			return upload(t, "photo.png", bytes.Repeat([]byte("x"), 1025))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			directory := t.TempDir()
			service, err := NewLocal(directory, 1024, []string{"image/png"})
			if err != nil {
				t.Fatal(err)
			}
			_, err = service.Save(context.Background(), tt.header(t))
			appErr, ok := apperror.As(err)
			if !ok || appErr.Status != 422 {
				t.Fatalf("expected validation error, got %v", err)
			}
			entries, err := os.ReadDir(directory)
			if err != nil || len(entries) != 0 {
				t.Fatalf("unexpected stored files: %v, %v", entries, err)
			}
		})
	}
}

func TestLocalCancellationAndUnsafeDelete(t *testing.T) {
	service, err := NewLocal(t.TempDir(), 1024, []string{"image/png"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := service.Save(ctx, nil); err != context.Canceled {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if err := service.Delete(ctx, "anything"); err != context.Canceled {
		t.Fatalf("expected cancellation, got %v", err)
	}
	for _, key := range []string{"../outside.png", "/tmp/file.png", "file.png", "01900000-0000-7000-8000-000000000000/../../file.png"} {
		if err := service.Delete(context.Background(), key); err == nil {
			t.Fatalf("accepted unsafe key: %s", key)
		}
	}
}

func TestLocalConfiguration(t *testing.T) {
	for _, tt := range []struct {
		directory string
		max       int64
		types     []string
	}{
		{"", 1024, []string{"image/png"}},
		{t.TempDir(), 0, []string{"image/png"}},
		{t.TempDir(), 1024, nil},
		{t.TempDir(), 1024, []string{"text/html"}},
	} {
		if _, err := NewLocal(tt.directory, tt.max, tt.types); err == nil {
			t.Fatal("accepted invalid configuration")
		}
	}
}
