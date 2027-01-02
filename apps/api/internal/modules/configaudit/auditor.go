package configaudit

import (
	"strings"
)

func AuditEnv(env map[string]string, asset AssetContext, unredactedDropped int) []AuditFinding {
	findings := make([]AuditFinding, 0)
	envLower := strings.ToLower(asset.Environment)
	isProd := envLower == "production"

	if unredactedDropped > 0 {
		findings = append(findings, AuditFinding{
			RuleCode:         "env_sensitive_key_unredacted",
			Category:         "secret_leak",
			Severity:         "high",
			OWASPCategory:    "A02:2025",
			Title:            "Nilai rahasia pada .env belum diredaksi sebelum dikirim",
			SummaryPlain:     "Server mendeteksi nilai pada key sensitif dan langsung membuangnya tanpa menyimpan.",
			ImpactPlain:      "Mengirim file .env mentah berisiko membocorkan kredensial di jaringan atau riwayat clipboard.",
			RemediationSteps: "Selalu gunakan perintah redaksi lokal di browser/terminal sebelum menempelkan isi .env.",
		})
	}

	if strings.EqualFold(env["APP_DEBUG"], "true") || env["APP_DEBUG"] == "1" {
		findings = append(findings, AuditFinding{
			RuleCode:         "env_app_debug_enabled",
			Category:         "config",
			Severity:         "high",
			OWASPCategory:    "A02:2025",
			Title:            "Mode debug aplikasi (APP_DEBUG) masih aktif",
			SummaryPlain:     "APP_DEBUG bernilai true sehingga aplikasi dapat menampilkan detail error internal.",
			ImpactPlain:      "Penyerang bisa mengetahui struktur folder, versi library, dan potongan konfigurasi dari pesan error.",
			RemediationSteps: "Ubah APP_DEBUG=false pada environment production/staging lalu bersihkan cache konfigurasi.",
		})
	}

	if isProd {
		appEnv := strings.ToLower(env["APP_ENV"])
		if appEnv == "local" || appEnv == "development" || appEnv == "dev" || appEnv == "testing" {
			findings = append(findings, AuditFinding{
				RuleCode:         "env_app_env_not_production",
				Category:         "config",
				Severity:         "medium",
				OWASPCategory:    "A02:2025",
				Title:            "APP_ENV bukan production pada website production",
				SummaryPlain:     "Website bertanda production memakai nilai APP_ENV untuk lingkungan pengembangan.",
				ImpactPlain:      "Proteksi khusus production seperti pembatasan error dan caching aman bisa tidak aktif.",
				RemediationSteps: "Set APP_ENV=production pada server live.",
			})
		}
		if nodeEnv := strings.ToLower(env["NODE_ENV"]); nodeEnv == "development" || nodeEnv == "dev" {
			findings = append(findings, AuditFinding{
				RuleCode:         "env_node_env_development",
				Category:         "config",
				Severity:         "medium",
				OWASPCategory:    "A02:2025",
				Title:            "NODE_ENV masih development di production",
				SummaryPlain:     "Konfigurasi Express/Node.js masih memakai mode development.",
				ImpactPlain:      "Stack trace bisa tampil ke pengguna dan optimasi keamanan/performa tidak berjalan penuh.",
				RemediationSteps: "Set NODE_ENV=production di environment service.",
			})
		}
	}

	if v, ok := env["APP_KEY"]; ok && v == "" && strings.ToLower(asset.AppStack) == "laravel" {
		findings = append(findings, AuditFinding{
			RuleCode:         "env_app_key_empty",
			Category:         "config",
			Severity:         "high",
			OWASPCategory:    "A04:2025",
			Title:            "APP_KEY Laravel kosong",
			SummaryPlain:     "Variabel APP_KEY terdeteksi kosong pada konfigurasi Laravel.",
			ImpactPlain:      "Enkripsi cookie/session dan signed URL menjadi lemah atau gagal berfungsi aman.",
			RemediationSteps: "Jalankan `php artisan key:generate` di server (jangan pernah kirim nilai APP_KEY ke Kedavra).",
		})
	}

	if strings.EqualFold(env["SESSION_SECURE_COOKIE"], "false") || strings.EqualFold(env["SESSION_HTTP_ONLY"], "false") {
		findings = append(findings, AuditFinding{
			RuleCode:         "env_session_cookie_insecure",
			Category:         "auth",
			Severity:         "medium",
			OWASPCategory:    "A07:2025",
			Title:            "Pengaturan cookie session belum aman",
			SummaryPlain:     "SESSION_SECURE_COOKIE atau SESSION_HTTP_ONLY disetel false.",
			ImpactPlain:      "Cookie login lebih rentan dicuri lewat jaringan HTTP polos atau XSS.",
			RemediationSteps: "Set SESSION_SECURE_COOKIE=true dan SESSION_HTTP_ONLY=true untuk website HTTPS.",
		})
	}

	if strings.TrimSpace(env["CORS_ALLOWED_ORIGINS"]) == "*" || strings.TrimSpace(env["ALLOWED_ORIGINS"]) == "*" {
		findings = append(findings, AuditFinding{
			RuleCode:         "env_cors_wildcard",
			Category:         "config",
			Severity:         "medium",
			OWASPCategory:    "A02:2025",
			Title:            "CORS mengizinkan semua origin (*)",
			SummaryPlain:     "Daftar origin CORS terdeteksi memakai wildcard `*`.",
			ImpactPlain:      "Situs lain dapat lebih mudah memanggil API aplikasi dari browser pengguna.",
			RemediationSteps: "Ganti `*` dengan daftar domain frontend resmi secara eksplisit.",
		})
	}

	if strings.ToLower(env["CI_ENV"]) == "development" || strings.ToLower(env["CI_ENVIRONMENT"]) == "development" {
		findings = append(findings, AuditFinding{
			RuleCode:         "env_ci_debug_enabled",
			Category:         "config",
			Severity:         "high",
			OWASPCategory:    "A02:2025",
			Title:            "Environment CodeIgniter masih development",
			SummaryPlain:     "CI_ENV / CI_ENVIRONMENT disetel development.",
			ImpactPlain:      "Error database dan stack trace dapat terlihat oleh pengunjung.",
			RemediationSteps: "Set CI_ENV=production di konfigurasi server/virtual host.",
		})
	}

	if strings.EqualFold(env["FIBER_DEBUG"], "true") {
		findings = append(findings, AuditFinding{
			RuleCode:         "env_fiber_debug_enabled",
			Category:         "config",
			Severity:         "medium",
			OWASPCategory:    "A02:2025",
			Title:            "Debug mode Go Fiber aktif",
			SummaryPlain:     "Variabel FIBER_DEBUG bernilai true.",
			ImpactPlain:      "Informasi internal aplikasi dapat terekspos pada respons atau log.",
			RemediationSteps: "Nonaktifkan FIBER_DEBUG pada server production.",
		})
	}

	return findings
}

func AuditGatewayConfig(raw string, asset AssetContext) []AuditFinding {
	clean := RedactConfigText(raw)
	lower := strings.ToLower(clean)
	findings := make([]AuditFinding, 0)

	isHAProxy := strings.Contains(lower, "frontend ") || strings.Contains(lower, "option forwardfor") || strings.Contains(lower, "backend ")
	isNginx := strings.Contains(lower, "server {") || strings.Contains(lower, "proxy_pass") || strings.Contains(lower, "server_tokens")
	isApache := strings.Contains(lower, "<virtualhost") || strings.Contains(lower, "servertokens") || strings.Contains(lower, "documentroot")

	if isNginx {
		if strings.Contains(lower, "server_tokens on") || !strings.Contains(lower, "server_tokens off") {
			findings = append(findings, AuditFinding{
				RuleCode:         "nginx_server_tokens_exposed",
				Category:         "config",
				Severity:         "low",
				OWASPCategory:    "A02:2025",
				Title:            "Nginx belum menyembunyikan versi (`server_tokens off`)",
				SummaryPlain:     "Konfigurasi Nginx tidak menonaktifkan `server_tokens`.",
				ImpactPlain:      "Penyerang dapat dengan mudah mengenali versi Nginx untuk mencari kelemahan spesifik.",
				RemediationSteps: "Tambahkan `server_tokens off;` di blok `http` atau `server` Nginx.",
			})
		}
		if strings.Contains(lower, "autoindex on") {
			findings = append(findings, AuditFinding{
				RuleCode:         "nginx_autoindex_on",
				Category:         "exposure",
				Severity:         "medium",
				OWASPCategory:    "A02:2025",
				Title:            "Directory listing Nginx aktif (`autoindex on`)",
				SummaryPlain:     "Ditemukan direktif `autoindex on` di konfigurasi Nginx.",
				ImpactPlain:      "Pengunjung dapat melihat daftar file sensitif di direktori tanpa file index.",
				RemediationSteps: "Ubah menjadi `autoindex off;` atau hapus direktif tersebut.",
			})
		}
		if !strings.Contains(lower, `\.env`) && !strings.Contains(lower, ".env") {
			findings = append(findings, AuditFinding{
				RuleCode:         "nginx_missing_dotenv_deny",
				Category:         "exposure",
				Severity:         "high",
				OWASPCategory:    "A02:2025",
				Title:            "Nginx belum memiliki aturan blokir file tersembunyi (`.env`/`.git`)",
				SummaryPlain:     "Tidak ditemukan blok `location` yang menolak akses file `.env` atau `.git`.",
				ImpactPlain:      "Jika document root salah arah, file konfigurasi rahasia dapat diunduh publik.",
				RemediationSteps: "Tambahkan `location ~ /\\.(env|git|ht) { deny all; return 404; }`.",
			})
		}
		stack := strings.ToLower(asset.AppStack)
		if (stack == "laravel" || stack == "wordpress" || stack == "ojs") &&
			strings.Contains(lower, ".php") &&
			!strings.Contains(lower, "storage") && !strings.Contains(lower, "uploads") {
			findings = append(findings, AuditFinding{
				RuleCode:         "nginx_missing_upload_php_block",
				Category:         "vuln",
				Severity:         "high",
				OWASPCategory:    "A05:2025",
				Title:            "Eksekusi PHP di folder upload/storage belum diblokir",
				SummaryPlain:     "Ditemukan handler PHP di Nginx tanpa aturan penolakan PHP di folder `storage/` atau `uploads/`.",
				ImpactPlain:      "Webshell yang lolos diunggah bisa dieksekusi langsung dan menyebabkan defacement judol.",
				RemediationSteps: "Blokir `location ~* /(storage|uploads)/.*\\.php$ { deny all; }` sebelum blok PHP utama.",
			})
		}
		if strings.Contains(lower, "proxy_pass") && !strings.Contains(lower, "x-forwarded-for") {
			findings = append(findings, AuditFinding{
				RuleCode:         "nginx_missing_forwarded_headers",
				Category:         "config",
				Severity:         "medium",
				OWASPCategory:    "A02:2025",
				Title:            "Nginx reverse proxy belum meneruskan `X-Forwarded-For`",
				SummaryPlain:     "Blok `proxy_pass` terdeteksi tanpa `proxy_set_header X-Forwarded-For`.",
				ImpactPlain:      "Aplikasi backend tidak menerima IP klien asli sehingga audit log dan rate limiting tidak akurat.",
				RemediationSteps: "Tambahkan `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` dan `X-Forwarded-Proto $scheme;`.",
			})
		}
		if strings.ToLower(asset.ProxyType) == "haproxy" && !strings.Contains(lower, "set_real_ip_from") {
			findings = append(findings, AuditFinding{
				RuleCode:         "nginx_missing_real_ip_from",
				Category:         "access_control",
				Severity:         "medium",
				OWASPCategory:    "A01:2025",
				Title:            "Nginx di belakang HAProxy belum mengatur `set_real_ip_from`",
				SummaryPlain:     "Tidak ditemukan `set_real_ip_from` untuk mempercayai hop HAProxy internal.",
				ImpactPlain:      "IP klien asli dari HAProxy tidak terbaca atau header `X-Forwarded-For` berisiko dipalsukan.",
				RemediationSteps: "Tambahkan `set_real_ip_from <IP_HAPROXY>;` dan `real_ip_header X-Forwarded-For;`.",
			})
		}
	}

	if isApache {
		if strings.Contains(lower, "servertokens full") || strings.Contains(lower, "servertokens os") || strings.Contains(lower, "serversignature on") {
			findings = append(findings, AuditFinding{
				RuleCode:         "apache_server_tokens_exposed",
				Category:         "config",
				Severity:         "low",
				OWASPCategory:    "A02:2025",
				Title:            "Apache2 membocorkan versi server",
				SummaryPlain:     "Ditemukan `ServerTokens Full/OS` atau `ServerSignature On`.",
				ImpactPlain:      "Informasi versi memudahkan pemetaan celah keamanan server.",
				RemediationSteps: "Gunakan `ServerTokens Prod` dan `ServerSignature Off`.",
			})
		}
		if strings.Contains(lower, "options") && strings.Contains(lower, "indexes") && !strings.Contains(lower, "-indexes") {
			findings = append(findings, AuditFinding{
				RuleCode:         "apache_indexes_enabled",
				Category:         "exposure",
				Severity:         "medium",
				OWASPCategory:    "A02:2025",
				Title:            "Directory listing Apache2 aktif (`Indexes`)",
				SummaryPlain:     "Konfigurasi memuat opsi `Indexes` tanpa `-Indexes`.",
				ImpactPlain:      "Daftar isi direktori dapat dilihat publik.",
				RemediationSteps: "Ubah menjadi `Options -Indexes` pada konfigurasi virtual host.",
			})
		}
		if !strings.Contains(lower, ".env") {
			findings = append(findings, AuditFinding{
				RuleCode:         "apache_missing_dotenv_deny",
				Category:         "exposure",
				Severity:         "high",
				OWASPCategory:    "A02:2025",
				Title:            "Apache2 belum memblokir akses file `.env`",
				SummaryPlain:     "Tidak ditemukan blok `<FilesMatch>` yang menolak `.env`.",
				ImpactPlain:      "File konfigurasi rahasia berisiko terbaca bila salah penempatan folder.",
				RemediationSteps: "Tambahkan `<FilesMatch \"^\\.(env|git)\"> Require all denied </FilesMatch>`.",
			})
		}
	}

	if isHAProxy {
		if !strings.Contains(lower, "option forwardfor") {
			findings = append(findings, AuditFinding{
				RuleCode:         "haproxy_missing_forwardfor",
				Category:         "access_control",
				Severity:         "medium",
				OWASPCategory:    "A01:2025",
				Title:            "HAProxy belum mengaktifkan `option forwardfor`",
				SummaryPlain:     "Tidak ditemukan `option forwardfor` pada konfigurasi HAProxy.",
				ImpactPlain:      "Backend Nginx/Laravel tidak menerima IP klien asli untuk rate limit dan log keamanan.",
				RemediationSteps: "Tambahkan `option forwardfor` di blok `defaults` atau `frontend` HTTP/HTTPS.",
			})
		}
		if !strings.Contains(lower, "x-forwarded-proto") {
			findings = append(findings, AuditFinding{
				RuleCode:         "haproxy_missing_forwarded_proto",
				Category:         "config",
				Severity:         "medium",
				OWASPCategory:    "A02:2025",
				Title:            "HAProxy belum meneruskan header `X-Forwarded-Proto`",
				SummaryPlain:     "Tidak ditemukan injeksi header `X-Forwarded-Proto`.",
				ImpactPlain:      "Aplikasi di belakang HAProxy bisa mengira koneksi masih HTTP sehingga redirect/cookie Secure bermasalah.",
				RemediationSteps: "Tambahkan `http-request set-header X-Forwarded-Proto https if { ssl_fc }`.",
			})
		}
		if strings.Contains(lower, ":80") && !strings.Contains(lower, "redirect scheme https") {
			findings = append(findings, AuditFinding{
				RuleCode:         "haproxy_http_no_https_redirect",
				Category:         "tls",
				Severity:         "high",
				OWASPCategory:    "A04:2025",
				Title:            "Frontend HTTP HAProxy belum mengalihkan ke HTTPS",
				SummaryPlain:     "Ditemukan bind port 80 tanpa aturan `redirect scheme https`.",
				ImpactPlain:      "Kunjungan pengguna berisiko berjalan di HTTP tanpa enkripsi.",
				RemediationSteps: "Tambahkan `http-request redirect scheme https unless { ssl_fc }`.",
			})
		}
		if strings.Contains(lower, "stats enable") && !strings.Contains(lower, "stats auth") {
			findings = append(findings, AuditFinding{
				RuleCode:         "haproxy_stats_unprotected",
				Category:         "access_control",
				Severity:         "high",
				OWASPCategory:    "A01:2025",
				Title:            "Halaman stats HAProxy aktif tanpa autentikasi",
				SummaryPlain:     "Ditemukan `stats enable` tanpa `stats auth`.",
				ImpactPlain:      "Topologi backend dan metrik lalu lintas dapat diakses publik.",
				RemediationSteps: "Batasi stats ke jaringan internal dan wajibkan `stats auth` (tanpa menempelkan password asli ke Kedavra).",
			})
		}
	}

	return findings
}
