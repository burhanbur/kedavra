package dependency

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

var (
	ErrUnsupportedManifest = errors.New("nama file manifest tidak didukung (gunakan composer.lock, package-lock.json, go.sum, atau requirements.txt)")
	ErrManifestTooLarge    = errors.New("ukuran file manifest melebihi batas 2 MB")
	ErrManifestInvalid     = errors.New("format file manifest tidak valid atau tidak memuat paket yang dapat diaudit")

	safePkgNamePattern = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9._/@-]{0,199}$`)
	safeVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,79}$`)
)

// ParseManifest identifies the ecosystem from the exact basename, hashes the raw
// bytes (SHA-256), and parses deduplicated package name/version pairs without executing code.
func ParseManifest(filename string, raw []byte) (ecosystem string, manifestName string, manifestHash string, pkgs []Package, err error) {
	if len(raw) == 0 {
		return "", "", "", nil, ErrManifestInvalid
	}
	if len(raw) > MaxManifestBytes {
		return "", "", "", nil, ErrManifestTooLarge
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return "", "", "", nil, ErrManifestInvalid
	}

	base := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(filename), "\\", "/")))
	sum := sha256.Sum256(raw)
	hashHex := hex.EncodeToString(sum[:])

	switch base {
	case "composer.lock":
		pkgs, err = parseComposerLock(raw)
		ecosystem = EcosystemComposer
	case "package-lock.json":
		pkgs, err = parsePackageLockJSON(raw)
		ecosystem = EcosystemNPM
	case "go.sum":
		pkgs, err = parseGoSum(raw)
		ecosystem = EcosystemGo
	case "requirements.txt":
		pkgs, err = parseRequirementsTxt(raw)
		ecosystem = EcosystemPip
	default:
		return "", "", "", nil, ErrUnsupportedManifest
	}
	if err != nil {
		return "", "", "", nil, err
	}
	if len(pkgs) == 0 {
		return "", "", "", nil, ErrManifestInvalid
	}
	return ecosystem, base, hashHex, pkgs, nil
}

func dedupAdd(seen map[string]struct{}, out []Package, ecosystem, name, version string) []Package {
	if len(out) >= MaxParsedPackages {
		return out
	}
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	if !safePkgNamePattern.MatchString(name) || !safeVersionPattern.MatchString(version) {
		return out
	}
	key := ecosystem + "|" + name + "|" + version
	if _, dup := seen[key]; dup {
		return out
	}
	seen[key] = struct{}{}
	return append(out, Package{Ecosystem: ecosystem, Name: name, Version: version})
}

func parseComposerLock(raw []byte) ([]Package, error) {
	var doc struct {
		Packages    []struct{ Name, Version string } `json:"packages"`
		PackagesDev []struct{ Name, Version string } `json:"packages-dev"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%w: composer.lock JSON tidak valid", ErrManifestInvalid)
	}
	seen := make(map[string]struct{})
	out := make([]Package, 0, len(doc.Packages)+len(doc.PackagesDev))
	for _, p := range doc.Packages {
		out = dedupAdd(seen, out, EcosystemComposer, p.Name, strings.TrimPrefix(p.Version, "v"))
	}
	for _, p := range doc.PackagesDev {
		out = dedupAdd(seen, out, EcosystemComposer, p.Name, strings.TrimPrefix(p.Version, "v"))
	}
	return out, nil
}

type npmDepNode struct {
	Version      string                `json:"version"`
	Dependencies map[string]npmDepNode `json:"dependencies"`
}

func parsePackageLockJSON(raw []byte) ([]Package, error) {
	var doc struct {
		Packages     map[string]struct{ Version string } `json:"packages"`
		Dependencies map[string]npmDepNode               `json:"dependencies"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%w: package-lock.json tidak valid", ErrManifestInvalid)
	}
	seen := make(map[string]struct{})
	out := make([]Package, 0, 64)
	if len(doc.Packages) > 0 {
		for k, v := range doc.Packages {
			if k == "" {
				continue // root project entry
			}
			name := k
			if idx := strings.LastIndex(name, "node_modules/"); idx >= 0 {
				name = name[idx+len("node_modules/"):]
			}
			out = dedupAdd(seen, out, EcosystemNPM, name, v.Version)
		}
		return out, nil
	}
	var walk func(deps map[string]npmDepNode, depth int)
	walk = func(deps map[string]npmDepNode, depth int) {
		if depth > 16 || len(out) >= MaxParsedPackages {
			return
		}
		for name, node := range deps {
			out = dedupAdd(seen, out, EcosystemNPM, name, node.Version)
			if len(node.Dependencies) > 0 {
				walk(node.Dependencies, depth+1)
			}
		}
	}
	walk(doc.Dependencies, 0)
	return out, nil
}

func parseGoSum(raw []byte) ([]Package, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	seen := make(map[string]struct{})
	out := make([]Package, 0, 64)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		mod := fields[0]
		ver := strings.TrimSuffix(fields[1], "/go.mod")
		if !strings.HasPrefix(ver, "v") {
			continue
		}
		out = dedupAdd(seen, out, EcosystemGo, mod, ver)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: go.sum gagal dibaca", ErrManifestInvalid)
	}
	return out, nil
}

func parseRequirementsTxt(raw []byte) ([]Package, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	seen := make(map[string]struct{})
	out := make([]Package, 0, 64)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if idx := strings.IndexByte(line, ';'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		name, ver, ok := strings.Cut(line, "==")
		if !ok {
			continue // require strictly pinned versions
		}
		if idx := strings.IndexByte(name, '['); idx >= 0 {
			name = name[:idx]
		}
		// Strip trailing hashes/options after version if present
		ver = strings.Fields(ver)[0]
		out = dedupAdd(seen, out, EcosystemPip, name, ver)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: requirements.txt gagal dibaca", ErrManifestInvalid)
	}
	return out, nil
}
