package whitebox

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

var (
	ErrZipSlip       = errors.New("arsip ZIP mengandung path traversal tidak aman (Zip-Slip)")
	ErrZipSymlink    = errors.New("arsip ZIP mengandung symlink yang tidak diizinkan")
	ErrZipBomb       = errors.New("arsip ZIP melebihi batas keamanan ukuran/jumlah file (Zip-Bomb)")
	ErrZipInvalid    = errors.New("arsip ZIP tidak valid atau rusak")

	skippedZipDirs = map[string]struct{}{
		"vendor":       {},
		"node_modules": {},
		".git":         {},
	}
	forbiddenSourceExts = map[string]struct{}{
		".pem": {},
		".key": {},
		".pfx": {},
		".p12": {},
		".sql": {},
	}
	forbiddenSourceNames = map[string]struct{}{
		"id_rsa":     {},
		"id_dsa":     {},
		"id_ecdsa":   {},
		"id_ed25519": {},
	}
)

type ZipExtractStats struct {
	ExtractedFiles     int
	SkippedFiles       int
	RejectedSensitive  int
	ExtractedBytes     int64
}

// SafeExtractZip extracts an in-memory ZIP safely into destDir with Zip-Slip, symlink,
// and Zip-Bomb guards while skipping vendor/, node_modules/, .git/, and forbidden secret files.
func SafeExtractZip(zipBytes []byte, destDir string) (ZipExtractStats, error) {
	var stats ZipExtractStats
	if int64(len(zipBytes)) > MaxZipCompressedBytes {
		return stats, ErrZipBomb
	}
	reader, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return stats, fmt.Errorf("%w: %v", ErrZipInvalid, err)
	}
	if len(reader.File) > MaxZipFiles {
		return stats, ErrZipBomb
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return stats, err
	}
	defer root.Close()

	for _, f := range reader.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return stats, ErrZipSymlink
		}
		cleanRel, skip, isSensitive, pErr := classifyZipPath(f.Name)
		if pErr != nil {
			return stats, pErr
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if isSensitive {
			stats.RejectedSensitive++
			continue
		}
		if skip {
			stats.SkippedFiles++
			continue
		}
		if stats.ExtractedFiles >= MaxZipFiles {
			return stats, ErrZipBomb
		}

		dirRel := path.Dir(cleanRel)
		if dirRel != "." {
			if err := mkdirAllRoot(root, dirRel); err != nil {
				return stats, err
			}
		}

		rc, err := f.Open()
		if err != nil {
			return stats, err
		}
		outFile, err := root.OpenFile(filepath.FromSlash(cleanRel), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			_ = rc.Close()
			return stats, err
		}
		remaining := MaxZipExtractedBytes - stats.ExtractedBytes
		if remaining <= 0 {
			_ = outFile.Close()
			_ = rc.Close()
			return stats, ErrZipBomb
		}
		perFileCap := int64(MaxSingleFileBytes)
		if remaining < perFileCap {
			perFileCap = remaining
		}
		written, copyErr := io.Copy(outFile, io.LimitReader(rc, perFileCap+1))
		_ = outFile.Close()
		_ = rc.Close()
		if copyErr != nil {
			return stats, copyErr
		}
		if written > perFileCap {
			return stats, ErrZipBomb
		}
		stats.ExtractedBytes += written
		stats.ExtractedFiles++
	}
	return stats, nil
}

func classifyZipPath(raw string) (clean string, skip bool, sensitive bool, err error) {
	if strings.ContainsRune(raw, 0) {
		return "", false, false, ErrZipSlip
	}
	norm := strings.ReplaceAll(raw, "\\", "/")
	if strings.HasPrefix(norm, "/") || (len(norm) >= 2 && norm[1] == ':') {
		return "", false, false, ErrZipSlip
	}
	parts := strings.Split(norm, "/")
	for _, seg := range parts {
		if seg == ".." {
			return "", false, false, ErrZipSlip
		}
	}
	cleaned := path.Clean(norm)
	if cleaned == "." || cleaned == "" {
		return "", true, false, nil
	}
	if strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "../") || cleaned == ".." {
		return "", false, false, ErrZipSlip
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if _, blocked := skippedZipDirs[strings.ToLower(seg)]; blocked {
			return cleaned, true, false, nil
		}
	}
	base := strings.ToLower(path.Base(cleaned))
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return cleaned, true, true, nil
	}
	if _, badName := forbiddenSourceNames[base]; badName {
		return cleaned, true, true, nil
	}
	ext := strings.ToLower(path.Ext(cleaned))
	if _, bad := forbiddenSourceExts[ext]; bad {
		return cleaned, true, true, nil
	}
	return cleaned, false, false, nil
}

func mkdirAllRoot(root *os.Root, dirRel string) error {
	cur := ""
	for _, seg := range strings.Split(dirRel, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		if err := root.Mkdir(filepath.FromSlash(cur), 0700); err != nil && !os.IsExist(err) {
			return err
		}
	}
	return nil
}
