package rbac

import (
	"regexp"
	"testing"
)

func TestPermissionCatalogValidAndUnique(t *testing.T) {
	pattern := regexp.MustCompile(`^[a-z][a-z0-9_-]*\.[a-z][a-z0-9_-]*$`)
	seen := make(map[string]struct{}, len(PermissionCatalog))
	for _, perm := range PermissionCatalog {
		if !pattern.MatchString(perm.Code) {
			t.Errorf("invalid permission code format: %q", perm.Code)
		}
		if perm.Name == "" {
			t.Errorf("permission %q has empty name", perm.Code)
		}
		if _, exists := seen[perm.Code]; exists {
			t.Errorf("duplicate permission code: %q", perm.Code)
		}
		seen[perm.Code] = struct{}{}
	}
	for _, required := range []string{
		"assets.read", "assets.verify", "assets.approve_active",
		"scans.create", "findings.read", "rules.manage", "baselines.manage",
		"ai.analyze", "assessments.manage", "dependencies.scan",
		"greybox.manage", "whitebox.manage", "repositories.manage",
		"reports.generate", "schedules.manage", "notifications.manage",
		"audit_logs.read",
	} {
		if _, ok := seen[required]; !ok {
			t.Errorf("missing required Kedavra permission: %q", required)
		}
	}
}
