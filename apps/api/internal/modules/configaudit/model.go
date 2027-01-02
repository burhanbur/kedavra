package configaudit

import "github.com/google/uuid"

const (
	InputTypeEnvRedacted  = "env_redacted"
	InputTypeServerConfig = "server_config"
	InputTypeProxyConfig  = "proxy_config"

	MaxConfigBytes = 512 * 1024
)

var forbiddenExtensions = []string{
	".pem", ".key", ".pfx", ".p12", ".sql", ".crt", ".cer", ".jks", ".keystore",
}

type AssetContext struct {
	ID          uuid.UUID `gorm:"column:id"`
	Environment string    `gorm:"column:environment"`
	AppStack    string    `gorm:"column:app_stack"`
	ProxyType   string    `gorm:"column:proxy_type"`
}

type AuditRequest struct {
	InputType        string `json:"input_type" validate:"required,oneof=env_redacted server_config proxy_config"`
	Filename         string `json:"filename" validate:"omitempty,max=255"`
	Content          string `json:"content" validate:"required"`
	IsClientRedacted bool   `json:"is_client_redacted"`
	PersistFindings  bool   `json:"persist_findings"`
}

type AuditFinding struct {
	RuleCode         string `json:"rule_code"`
	Category         string `json:"category"`
	Severity         string `json:"severity"`
	OWASPCategory    string `json:"owasp_category"`
	Title            string `json:"title"`
	SummaryPlain     string `json:"summary_plain"`
	ImpactPlain      string `json:"impact_plain"`
	RemediationSteps string `json:"remediation_steps"`
}

type PlaybookItem struct {
	Title       string `json:"title"`
	Risk        string `json:"risk"`
	Action      string `json:"action"`
	OWASPCategory string `json:"owasp_category"`
}

type PlaybookResponse struct {
	AppStack  string         `json:"app_stack"`
	ProxyType string         `json:"proxy_type"`
	Items     []PlaybookItem `json:"items"`
}

type AuditResponse struct {
	InputType         string         `json:"input_type"`
	AppStack          string         `json:"app_stack"`
	ProxyType         string         `json:"proxy_type"`
	FindingsCount     int            `json:"findings_count"`
	PersistedCount    int            `json:"persisted_count"`
	RedactedKeyCount  int            `json:"redacted_key_count"`
	Findings          []AuditFinding `json:"findings"`
	Playbook          PlaybookResponse `json:"playbook"`
}
