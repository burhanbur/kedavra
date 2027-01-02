package http

import (
	"strings"

	"github.com/bmafazi/kedavra/apps/api/internal/config"
	httpmiddleware "github.com/bmafazi/kedavra/apps/api/internal/http/middleware"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/ai"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/assessment"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/asset"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auditlog"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/auth"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/configaudit"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/dependency"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/findingcollab"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/greybox"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/notification"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/rbac"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/report"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/scan"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/schedule"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/user"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/verification"
	"github.com/bmafazi/kedavra/apps/api/internal/modules/whitebox"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
)

type permissionMiddleware func(permissionCode string) fiber.Handler

// Routes contains HTTP handlers and authorization middleware registered by the application.
type Routes struct {
	Health            *HealthHandler
	Auth              *auth.Handler
	User              *user.Handler
	RBAC              *rbac.Handler
	AuditLog          *auditlog.Handler
	Asset             *asset.Handler
	Verification      *verification.Handler
	Scan              *scan.Handler
	AI                *ai.Handler
	Assessment        *assessment.Handler
	FindingCollab     *findingcollab.Handler
	GreyBox           *greybox.Handler
	Report            *report.Handler
	Dependency        *dependency.Handler
	ConfigAudit       *configaudit.Handler
	WhiteBox          *whitebox.Handler
	Schedule          *schedule.Handler
	Notification      *notification.Handler
	RateLimit         fiber.Handler
	Authenticate      fiber.Handler
	RequirePermission permissionMiddleware
}

func Register(app *fiber.App, cfg config.Config, routes Routes) {
	app.Use(httpmiddleware.RequestID())
	app.Use(httpmiddleware.SecurityHeaders())
	app.Use(cors.New(cors.Config{
		AllowOrigins:     strings.Join(cfg.CORS.AllowedOrigins, ","),
		AllowMethods:     "GET,POST,PUT,PATCH,DELETE,OPTIONS",
		AllowHeaders:     "Accept,Authorization,Content-Type,X-Request-ID",
		ExposeHeaders:    "Retry-After,X-RateLimit-Limit,X-RateLimit-Remaining,X-RateLimit-Reset,X-Request-ID",
		AllowCredentials: cfg.CORS.AllowCredentials,
		MaxAge:           300,
	}))

	healthGroup := app.Group("/health")
	healthGroup.Get("/live", routes.Health.Live)
	healthGroup.Get("/ready", routes.Health.Ready)

	api := app.Group("/api/v1", routes.RateLimit)
	auth.RegisterRoutes(api, routes.Auth, routes.Authenticate)
	user.RegisterRoutes(api, routes.User, routes.Authenticate, userPermissionMiddleware(routes.RequirePermission))
	rbac.RegisterRoutes(api, routes.RBAC, routes.Authenticate, rbacPermissionMiddleware(routes.RequirePermission))
	auditlog.RegisterRoutes(api, routes.AuditLog, routes.Authenticate, auditLogPermissionMiddleware(routes.RequirePermission))
	asset.RegisterRoutes(api, routes.Asset, routes.Authenticate, assetPermissionMiddleware(routes.RequirePermission))
	verification.RegisterRoutes(api, routes.Verification, routes.Authenticate, verificationPermissionMiddleware(routes.RequirePermission))
	scan.RegisterRoutes(api, routes.Scan, routes.Authenticate, scanPermissionMiddleware(routes.RequirePermission))
	ai.RegisterRoutes(api, routes.AI, routes.Authenticate, aiPermissionMiddleware(routes.RequirePermission))
	assessment.RegisterRoutes(api, routes.Assessment, routes.Authenticate, assessmentPermissionMiddleware(routes.RequirePermission))
	findingcollab.RegisterRoutes(api, routes.FindingCollab, routes.Authenticate, findingCollabPermissionMiddleware(routes.RequirePermission))
	greybox.RegisterRoutes(api, routes.GreyBox, routes.Authenticate, greyboxPermissionMiddleware(routes.RequirePermission))
	report.RegisterRoutes(api, routes.Report, routes.Authenticate, reportPermissionMiddleware(routes.RequirePermission))
	dependency.RegisterRoutes(api, routes.Dependency, routes.Authenticate, dependencyPermissionMiddleware(routes.RequirePermission))
	configaudit.RegisterRoutes(api, routes.ConfigAudit, routes.Authenticate, configAuditPermissionMiddleware(routes.RequirePermission))
	whitebox.RegisterRoutes(api, routes.WhiteBox, routes.Authenticate, whiteboxPermissionMiddleware(routes.RequirePermission))
	schedule.RegisterRoutes(api, routes.Schedule, routes.Authenticate, schedulePermissionMiddleware(routes.RequirePermission))
	notification.RegisterRoutes(api, routes.Notification, routes.Authenticate, notificationPermissionMiddleware(routes.RequirePermission))
}

func userPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func rbacPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func auditLogPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func assetPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func verificationPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func scanPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func aiPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func assessmentPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func findingCollabPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func greyboxPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func reportPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func dependencyPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func configAuditPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func whiteboxPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func schedulePermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}

func notificationPermissionMiddleware(require permissionMiddleware) func(string) fiber.Handler {
	return func(permissionCode string) fiber.Handler { return require(permissionCode) }
}
