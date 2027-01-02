package configaudit

import "strings"

func BuildPlaybook(appStack, proxyType string) PlaybookResponse {
	stack := strings.ToLower(strings.TrimSpace(appStack))
	proxy := strings.ToLower(strings.TrimSpace(proxyType))
	items := make([]PlaybookItem, 0, 8)

	switch stack {
	case "laravel":
		items = append(items,
			PlaybookItem{
				Title:         "Matikan APP_DEBUG di Production",
				Risk:          "Stack trace, path file, dan sebagian config bisa bocor ke publik.",
				Action:        "Set `APP_ENV=production` dan `APP_DEBUG=false`, lalu jalankan `php artisan config:cache`.",
				OWASPCategory: "A02:2025",
			},
			PlaybookItem{
				Title:         "Konfigurasi TrustProxies untuk HAProxy/Nginx",
				Risk:          "URL HTTPS, deteksi IP klien asli, dan rate limiting bisa keliru atau bisa dipalsukan via `X-Forwarded-For`.",
				Action:        "Daftarkan hanya IP proxy internal di `TrustProxies` (bukan `*` jika bisa diakses langsung).",
				OWASPCategory: "A01:2025",
			},
			PlaybookItem{
				Title:         "Blokir Eksekusi PHP di `storage/` & `uploads/`",
				Risk:          "File upload berbahaya (webshell) bisa dieksekusi langsung menjadi RCE/defacement judol.",
				Action:        "Tambahkan rule Nginx/Apache2 yang menolak eksekusi `*.php` di dalam folder `/storage/` dan `/uploads/`.",
				OWASPCategory: "A05:2025",
			},
			PlaybookItem{
				Title:         "Perketat Sanctum, Cookie & CORS",
				Risk:          "Session hijacking atau akses API lintas domain tidak sah.",
				Action:        "Set `SESSION_SECURE_COOKIE=true`, `SESSION_HTTP_ONLY=true`, dan hindari `CORS allowed_origins: ['*']` saat memakai credentials.",
				OWASPCategory: "A07:2025",
			},
		)
	case "wordpress":
		items = append(items,
			PlaybookItem{
				Title:         "Matikan Editor File Admin & Debug",
				Risk:          "Jika akun admin bobol, penyerang bisa langsung menyisipkan script judol lewat editor tema/plugin.",
				Action:        "Tambahkan `define('DISALLOW_FILE_EDIT', true);` dan `define('WP_DEBUG', false);` di `wp-config.php`.",
				OWASPCategory: "A02:2025",
			},
			PlaybookItem{
				Title:         "Blokir Eksekusi PHP di `wp-content/uploads/`",
				Risk:          "Upload backdoor/webshell ke media library bisa langsung dieksekusi.",
				Action:        "Tolak eksekusi `*.php` di direktori `wp-content/uploads/` pada Nginx/Apache2.",
				OWASPCategory: "A05:2025",
			},
			PlaybookItem{
				Title:         "Batasi `xmlrpc.php` & Perbarui Plugin Rutin",
				Risk:          "Brute-force dan celah plugin usang adalah jalur utama website WordPress disusupi judol.",
				Action:        "Blokir atau rate-limit `xmlrpc.php`, hapus plugin tidak terpakai, dan aktifkan update keamanan rutin.",
				OWASPCategory: "A03:2025",
			},
		)
	case "ojs":
		items = append(items,
			PlaybookItem{
				Title:         "Pindahkan `files_dir` ke Luar Webroot Publik",
				Risk:          "File submission jurnal yang mengandung script berbahaya berisiko diakses dan dieksekusi langsung.",
				Action:        "Pastikan `files_dir` di `config.inc.php` berada di luar folder `public/` dan nonaktifkan eksekusi PHP di folder file.",
				OWASPCategory: "A05:2025",
			},
			PlaybookItem{
				Title:         "Kunci Akses `config.inc.php` & Folder Cache",
				Risk:          "File konfigurasi bisa terbaca bila web server salah konfigurasi.",
				Action:        "Blokir akses HTTP ke `config.inc.php`, `.htaccess`, `.env`, dan folder `cache/`.",
				OWASPCategory: "A02:2025",
			},
		)
	case "codeigniter3":
		items = append(items,
			PlaybookItem{
				Title:         "Set ENVIRONMENT ke `production`",
				Risk:          "Pesan error PHP/database tampil detail ke pengunjung.",
				Action:        "Pastikan `CI_ENV=production` dan `display_errors=0` di server production.",
				OWASPCategory: "A02:2025",
			},
			PlaybookItem{
				Title:         "Pindahkan `application/` & `system/` di Luar Webroot",
				Risk:          "Akses langsung ke file config/controller jika aturan server gagal.",
				Action:        "Arahkan document root hanya ke folder `public/` dan aktifkan `csrf_protection = TRUE`.",
				OWASPCategory: "A01:2025",
			},
		)
	case "go_fiber":
		items = append(items,
			PlaybookItem{
				Title:         "Batasi `TrustedProxies` & CORS",
				Risk:          "Header IP klien bisa dipalsukan dan API terbuka ke origin tak dikenal.",
				Action:        "Aktifkan `EnableTrustedProxyCheck: true` dengan daftar IP proxy internal saja, dan jangan pakai wildcard `*` dengan credentials.",
				OWASPCategory: "A01:2025",
			},
		)
	case "express":
		items = append(items,
			PlaybookItem{
				Title:         "Gunakan `NODE_ENV=production` & Helmet",
				Risk:          "Stack trace bocor dan header keamanan default hilang.",
				Action:        "Set `NODE_ENV=production`, pasang middleware `helmet()`, nonaktifkan `x-powered-by`, dan set `app.set('trust proxy', 1)` sesuai jumlah hop proxy.",
				OWASPCategory: "A02:2025",
			},
		)
	case "react":
		items = append(items,
			PlaybookItem{
				Title:         "Jangan Taruh Secret di `VITE_*`",
				Risk:          "Semua variable `VITE_*` ikut masuk ke bundle JavaScript publik di browser.",
				Action:        "Simpan API key/secret hanya di backend; frontend cukup memanggil endpoint backend.",
				OWASPCategory: "A02:2025",
			},
		)
	}

	if proxy == "haproxy" || proxy == "nginx" || proxy == "apache2" {
		items = append(items, PlaybookItem{
			Title:         "Sinkronkan Header Proxy (`X-Forwarded-For` / `Proto`)",
			Risk:          "Redirect loop HTTPS, cookie `Secure` gagal terpasang, atau log mencatat IP proxy alih-alih IP penyerang.",
			Action:        "Teruskan `X-Forwarded-For` & `X-Forwarded-Proto` dari gateway terluar dan percayai hanya IP hop proxy sebelumnya.",
			OWASPCategory: "A02:2025",
		})
	}

	return PlaybookResponse{
		AppStack:  stack,
		ProxyType: proxy,
		Items:     items,
	}
}
