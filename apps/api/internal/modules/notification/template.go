package notification

import (
	"fmt"
	"strings"
)

type AlertMessage struct {
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Asset    string `json:"asset"`
	Body     string `json:"body"`
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 3
	case "high":
		return 2
	case "medium":
		return 1
	default:
		return 0
	}
}

func stripCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

// BuildPlainAlertMessage creates a concise, non-technical Indonesian alert suitable for
// Telegram, Email, and Webhook payloads without including raw HTTP bodies or secrets.
func BuildPlainAlertMessage(assetName, hostname, highestSeverity string, criticalCount, highCount, mediumCount int, hasJudolOrDeface bool) AlertMessage {
	safeAsset := stripCRLF(assetName)
	safeHost := stripCRLF(hostname)
	sev := strings.ToLower(strings.TrimSpace(highestSeverity))
	if sev == "" {
		sev = "medium"
	}

	title := fmt.Sprintf("[Kedavra][%s] Temuan keamanan pada %s", strings.ToUpper(sev), safeAsset)
	var parts []string
	if hasJudolOrDeface {
		title = fmt.Sprintf("[Kedavra][%s] Indikasi judol/cloaking/defacement pada %s", strings.ToUpper(sev), safeAsset)
		parts = append(parts, fmt.Sprintf("Peringatan dini: ditemukan indikasi spam judol, cloaking, atau perubahan tampilan pada %s (%s).", safeAsset, safeHost))
	} else {
		parts = append(parts, fmt.Sprintf("Scan keamanan pada %s (%s) menemukan masalah yang perlu segera ditinjau.", safeAsset, safeHost))
	}
	parts = append(parts, fmt.Sprintf("Ringkasan: %d kritis, %d tinggi, %d sedang.", criticalCount, highCount, mediumCount))
	parts = append(parts, "Buka dashboard Kedavra untuk melihat detail temuan dan panduan perbaikan bahasa awam.")

	return AlertMessage{
		Title:    title,
		Severity: sev,
		Asset:    safeHost,
		Body:     strings.Join(parts, "\n"),
	}
}

func BuildTestAlertMessage(channelName string) AlertMessage {
	safeName := stripCRLF(channelName)
	return AlertMessage{
		Title:    "[Kedavra] Tes Notifikasi Berhasil",
		Severity: "info",
		Asset:    "kedavra",
		Body:     fmt.Sprintf("Ini adalah pesan tes dari Kedavra untuk channel %q. Konfigurasi notifikasi sudah aktif dan siap mengirim peringatan keamanan.", safeName),
	}
}
