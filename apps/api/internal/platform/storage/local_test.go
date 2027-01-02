package storage

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"io"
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

func TestLocalSaveOpenAndDelete(t *testing.T) {
	var imageData bytes.Buffer
	if err := png.Encode(&imageData, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	service, err := NewLocal(directory, 1024, []string{"image/png", "text/plain", "application/pdf"})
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
	rc, err := service.Open(context.Background(), file.Key)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	opened, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(opened, imageData.Bytes()) {
		t.Fatal("opened data differs")
	}
	info, err := os.Stat(filepath.Join(directory, file.Key))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("unsafe permissions: %v", info.Mode())
	}
	txtFile, err := service.Save(context.Background(), upload(t, "poc.txt", []byte("GET / HTTP/1.1\nHost: example.test\n")))
	if err != nil || txtFile.ContentType != "text/plain" || !strings.HasSuffix(txtFile.Key, ".txt") {
		t.Fatalf("expected valid txt upload, got %+v err=%v", txtFile, err)
	}
	pdfFile, err := service.Save(context.Background(), upload(t, "report.pdf", []byte("%PDF-1.4\n1 0 obj\n<<>>\nendobj\n")))
	if err != nil || pdfFile.ContentType != "application/pdf" || !strings.HasSuffix(pdfFile.Key, ".pdf") {
		t.Fatalf("expected valid pdf upload, got %+v err=%v", pdfFile, err)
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
		name  string
		types []string
		data  []byte
		file  string
		nilH  bool
	}{
		{"missing", []string{"image/png"}, nil, "", true},
		{"empty", []string{"image/png"}, nil, "empty.png", false},
		{"spoofed png", []string{"image/png"}, []byte("not an image"), "photo.png", false},
		{"oversized", []string{"image/png"}, bytes.Repeat([]byte("x"), 1025), "photo.png", false},
		{"html as txt", []string{"text/plain"}, []byte("<html><body><script>alert(1)</script></body></html>"), "poc.txt", false},
		{"svg as txt", []string{"text/plain"}, []byte("<svg onload=alert(1)></svg>"), "poc.txt", false},
		{"php as txt", []string{"text/plain"}, []byte("<?php system('id'); ?>"), "poc.txt", false},
		{"elf as txt", []string{"text/plain"}, []byte("\x7fELF\x02\x01\x01"), "poc.txt", false},
		{"pe mz as txt", []string{"text/plain"}, []byte("MZ\x90\x00"), "poc.txt", false},
		{"shebang as txt", []string{"text/plain"}, []byte("#!/bin/sh\necho hi\n"), "poc.txt", false},
		{"null byte txt", []string{"text/plain"}, []byte("hello\x00world"), "poc.txt", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			directory := t.TempDir()
			service, err := NewLocal(directory, 1024, tt.types)
			if err != nil {
				t.Fatal(err)
			}
			var h *multipart.FileHeader
			if !tt.nilH {
				h = upload(t, tt.file, tt.data)
			}
			_, err = service.Save(context.Background(), h)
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

func TestLocalCancellationAndUnsafeKeys(t *testing.T) {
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
	if _, err := service.Open(ctx, "anything"); err != context.Canceled {
		t.Fatalf("expected cancellation, got %v", err)
	}
	for _, key := range []string{"../outside.png", "/tmp/file.png", "file.png", "01900000-0000-7000-8000-000000000000/../../file.png"} {
		if err := service.Delete(context.Background(), key); err == nil {
			t.Fatalf("accepted unsafe delete key: %s", key)
		}
		if _, err := service.Open(context.Background(), key); err == nil {
			t.Fatalf("accepted unsafe open key: %s", key)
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
		{t.TempDir(), 1024, []string{"image/svg+xml"}},
	} {
		if _, err := NewLocal(tt.directory, tt.max, tt.types); err == nil {
			t.Fatal("accepted invalid configuration")
		}
	}
}
