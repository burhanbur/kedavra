package scan

import "strings"

// PlaybookEntry holds plain-Indonesian remediation guidance for one finding rule_code,
// with targeted variants per app_stack and proxy_type.
type PlaybookEntry struct {
	RuleCode         string
	Title            string
	SummaryPlain     string
	ImpactPlain      string
	RemediationSteps string
	StackGuidance    map[string]string
	ProxyGuidance    map[string]string
}

// PlaybookResolution is the API payload returned inside finding detail responses.
type PlaybookResolution struct {
	RuleCode         string `json:"rule_code"`
	Title            string `json:"title"`
	SummaryPlain     string `json:"summary_plain"`
	ImpactPlain      string `json:"impact_plain"`
	RemediationSteps string `json:"remediation_steps"`
	AppStack         string `json:"app_stack"`
	StackGuidance    string `json:"stack_guidance"`
	ProxyType        string `json:"proxy_type"`
	ProxyGuidance    string `json:"proxy_guidance"`
}

var (
	allAppStacks = []string{"laravel", "wordpress", "ojs", "codeigniter3", "go_fiber", "react", "express"}
	allProxies   = []string{"nginx", "apache2", "haproxy"}

	tlsStack = map[string]string{
		"laravel":      "Set `APP_URL=https://...` dan aktifkan `URL::forceScheme('https')` di `AppServiceProvider` pada environment production.",
		"wordpress":    "Perbarui WordPress Address & Site Address ke `https://` lalu pastikan tidak ada URL aset hardcoded `http://` di theme.",
		"ojs":          "Set `force_ssl = On` dan `base_url` berawalan `https://` pada `config.inc.php`.",
		"codeigniter3": "Set `$config['base_url'] = 'https://...'` pada `application/config/config.php`.",
		"go_fiber":     "Akhiri TLS di reverse proxy atau gunakan `ListenTLS`, dan pastikan link/redirect aplikasi memakai `https://`.",
		"react":        "Gunakan `https://` untuk semua `VITE_API_BASE_URL` dan aset eksternal sebelum `vite build`.",
		"express":      "Aktifkan `app.set('trust proxy', 1)` dan redirect HTTP ke HTTPS di proxy atau middleware.",
	}
	tlsProxy = map[string]string{
		"nginx":   "Aktifkan `ssl_protocols TLSv1.2 TLSv1.3;`, matikan cipher lemah, dan redirect port 80 ke 443 (`return 301 https://$host$request_uri;`).",
		"apache2": "Set `SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1` dan aktifkan redirect HTTPS di VirtualHost port 80.",
		"haproxy": "Gunakan `ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets` dan `http-request redirect scheme https unless { ssl_fc }`.",
	}

	headerStack = map[string]string{
		"laravel":      "Tambahkan middleware global response header (CSP, HSTS, XCTO, XFO, Referrer-Policy, Permissions-Policy) di `bootstrap/app.php` atau `Kernel`.",
		"wordpress":    "Pasang header melalui web server atau plugin hardening tepercaya; uji CSP bertahap agar editor admin tidak terganggu.",
		"ojs":          "Pasang header keamanan di level Nginx/Apache2 di depan OJS agar tidak tertimpa saat upgrade versi OJS.",
		"codeigniter3": "Tambahkan header via hook `post_controller_constructor` atau di level web server (disarankan di proxy).",
		"go_fiber":     "Gunakan middleware `helmet` (`github.com/gofiber/fiber/v2/middleware/helmet`) dengan nilai CSP ketat sesuai kebutuhan.",
		"react":        "Header keamanan dikirim oleh web server/CDN yang melayani hasil build `dist/`; pastikan tidak menaruh inline script tanpa nonce.",
		"express":      "Pasang package `helmet` (`app.use(helmet())`) lalu sesuaikan direktif `contentSecurityPolicy`.",
	}
	headerProxy = map[string]string{
		"nginx":   "Tambahkan `add_header ... always;` di server block HTTPS untuk CSP, HSTS, `X-Content-Type-Options nosniff`, `X-Frame-Options DENY`, `Referrer-Policy`, dan `Permissions-Policy`.",
		"apache2": "Aktifkan `mod_headers` dan tambahkan `Header always set ...` di konfigurasi VirtualHost HTTPS.",
		"haproxy": "Tambahkan `http-response set-header ...` pada frontend/backend HTTPS untuk setiap header keamanan yang belum ada.",
	}

	cookieStack = map[string]string{
		"laravel":      "Di `config/session.php` set `secure => true`, `http_only => true`, dan `same_site => 'lax'` (atau `'strict'`).",
		"wordpress":    "Pastikan `FORCE_SSL_ADMIN` aktif di `wp-config.php` serta `session.cookie_secure`/`cookie_httponly`/`cookie_samesite` di `php.ini`.",
		"ojs":          "Set `session_check_ip`, `force_ssl = On` di `config.inc.php`, dan aktifkan flag `cookie_secure`/`cookie_httponly`/`cookie_samesite` di `php.ini`.",
		"codeigniter3": "Di `application/config/config.php` set `cookie_secure = TRUE`, `cookie_httponly = TRUE`, dan pastikan header cookie memakai `SameSite=Lax`.",
		"go_fiber":     "Pada `fiber.Cookie` set `Secure: true`, `HTTPOnly: true`, dan `SameSite: fiber.CookieSameSiteLaxMode`.",
		"react":        "Jangan simpan session token sensitif di `localStorage` jika dapat memakai cookie `HttpOnly` + `Secure` + `SameSite` dari backend.",
		"express":      "Pada `express-session`/`res.cookie` set `{ secure: true, httpOnly: true, sameSite: 'lax' }`.",
	}
	cookieProxy = map[string]string{
		"nginx":   "Jika aplikasi lama belum mendukung flag cookie, gunakan `proxy_cookie_flags ~ secure httponly samesite=lax;` pada Nginx.",
		"apache2": "Gunakan `Header edit Set-Cookie ^(.*)$ $1;HttpOnly;Secure;SameSite=Lax` untuk cookie yang belum memiliki atribut tersebut.",
		"haproxy": "Pastikan backend mengirim atribut cookie aman atau tambahkan rewrite aman via `http-response replace-header Set-Cookie` bila backend legacy.",
	}

	corsStack = map[string]string{
		"laravel":      "Perbarui `config/cors.php`: isi `allowed_origins` dengan domain resmi spesifik (jangan `*` saat `supports_credentials = true`).",
		"wordpress":    "Audit plugin/API REST atau filter `rest_pre_serve_request` agar tidak memantulkan `Origin` sembarangan.",
		"ojs":          "Batasi CORS pada endpoint API jurnal hanya ke origin resmi kampus/instansi.",
		"codeigniter3": "Hapus `header('Access-Control-Allow-Origin: *')` dan validasi `Origin` terhadap allowlist statis.",
		"go_fiber":     "Konfigurasi `cors.Config{AllowOrigins: \"https://domain-resmi\", AllowCredentials: true}` secara eksplisit tanpa wildcard.",
		"react":        "CORS dikonfigurasi di server API, bukan di frontend React; pastikan domain produksi React terdaftar pada allowlist API.",
		"express":      "Gunakan package `cors` dengan daftar `origin: ['https://domain-resmi']` dan hindari `origin: true` bila `credentials: true`.",
	}
	corsProxy = map[string]string{
		"nginx":   "Hindari `add_header Access-Control-Allow-Origin $http_origin;`; gunakan `map` allowlist origin resmi saja.",
		"apache2": "Jangan echo header `Origin` mentah via `Header set`; batasi dengan ekspresi `SetEnvIf Origin` allowlist.",
		"haproxy": "Hanya izinkan header CORS untuk origin yang cocok dengan ACL allowlist eksplisit.",
	}

	exposureStack = map[string]string{
		"laravel":      "Arahkan document root web server HANYA ke folder `public/` (bukan root project), hapus `phpinfo.php`/backup, dan segera rotasi `APP_KEY` serta password DB bila `.env` sempat terbuka.",
		"wordpress":    "Pindahkan file backup keluar `public_html`, blokir `wp-config.php`/`.git`, hapus file uji seperti `phpinfo.php`, dan rotasi password DB/salt jika terekspos.",
		"ojs":          "Pastikan `files_dir` OJS berada DI LUAR web root, lindungi `config.inc.php`, dan hapus arsip backup dari folder publik.",
		"codeigniter3": "Blokir akses langsung ke `application/`, `system/`, `.env`, dan `.git`, serta pindahkan backup keluar document root.",
		"go_fiber":     "Jangan serve direktori root repo via `app.Static`; sajikan hanya folder aset publik terkurasi.",
		"react":        "Jangan pernah commit atau menaruh secret backend di file `.env` frontend (`VITE_*`); build hanya menyajikan folder `dist/`.",
		"express":      "Batasi `express.static('public')` pada folder aset publik saja dan jangan meletakkan `.env`/backup di dalamnya.",
	}
	exposureProxy = map[string]string{
		"nginx":   "Tambahkan `location ~ /\\.(env|git) { deny all; return 404; }`, `autoindex off;`, dan blokir ekstensi backup (`\\.(sql|zip|tar|gz|bak)$`).",
		"apache2": "Gunakan `Options -Indexes`, `<FilesMatch \"^(\\.env|\\.git|phpinfo\\.php)\"> Require all denied </FilesMatch>`, serta blokir file backup.",
		"haproxy": "Tambahkan `http-request deny if { path_beg /.env /.git } or { path_end .sql .zip .bak /phpinfo.php }`.",
	}

	errorStack = map[string]string{
		"laravel":      "Set `APP_ENV=production` dan `APP_DEBUG=false` di `.env`, lalu jalankan `php artisan config:cache`.",
		"wordpress":    "Set `WP_DEBUG` dan `WP_DEBUG_DISPLAY` ke `false` di `wp-config.php`; aktifkan `WP_DEBUG_LOG` ke lokasi privat saja.",
		"ojs":          "Set `debug = Off`, `show_stacktrace = Off`, dan `display_errors = Off` di `config.inc.php`.",
		"codeigniter3": "Set `ENVIRONMENT` ke `production` di `index.php` dan matikan `display_errors` di `php.ini`.",
		"go_fiber":     "Gunakan error handler terpusat yang hanya mengembalikan pesan aman umum ke klien dan mencatat detail ke log server.",
		"react":        "Nonaktifkan source map publik pada produksi jika sensitif dan gunakan Error Boundary tanpa menampilkan stack trace.",
		"express":      "Set `NODE_ENV=production` dan pasang error-handling middleware terakhir yang tidak mengembalikan `err.stack`.",
	}
	errorProxy = map[string]string{
		"nginx":   "Gunakan `proxy_intercept_errors on;` dengan halaman error statis umum agar detail upstream tidak tampil ke publik.",
		"apache2": "Konfigurasi `ErrorDocument 500 /error/500.html` dan matikan `ServerSignature Off`.",
		"haproxy": "Pasang `errorfile 500`/`502`/`503` generik di backend/frontend.",
	}

	judolStack = map[string]string{
		"laravel":      "Audit perubahan di `resources/views/`, `routes/`, `public/index.php`, serta `composer.json`; rotasi credential admin/SSH/DB dan aktifkan backup bersih terjadwal.",
		"wordpress":    "Periksa plugin/theme bajakan atau usang, audit `wp_posts`/`wp_options`, file `index.php`/`.htaccess`, `wp-cron`, lalu reinstall core WordPress dari sumber resmi.",
		"ojs":          "Periksa plugin custom, template `.tpl`, folder `files_dir` (cegah upload PHP), dan upgrade OJS ke rilis keamanan terbaru.",
		"codeigniter3": "Audit `application/views/`, `index.php`, `.htaccess`, dan endpoint upload file; perketat validasi MIME/ekstensi upload.",
		"go_fiber":     "Audit template HTML, endpoint upload/CMS, dependensi, dan log reverse proxy untuk memastikan tidak ada injeksi di layer upstream.",
		"react":        "Periksa `index.html`, script pihak ketiga, pipeline CI/CD, dan token deploy CDN terhadap injeksi script asing.",
		"express":      "Audit view template, dependency npm, middleware redirect, dan sanitasi input user yang dirender ke HTML.",
	}
	judolProxy = map[string]string{
		"nginx":   "Audit seluruh `rewrite`, `return 301/302`, `sub_filter`, dan blok `if ($http_user_agent ...)` yang mungkin disisipkan pihak ketiga.",
		"apache2": "Periksa seluruh file `.htaccess` (termasuk di subfolder upload/cache) terhadap `RewriteRule` mencurigakan atau kondisi `Googlebot`.",
		"haproxy": "Audit aturan `http-request redirect`, `http-response`, dan ACL User-Agent pada `haproxy.cfg`.",
	}

	sriStack = map[string]string{
		"laravel":      "Build aset lokal via Vite atau tambahkan atribut `integrity=\"sha384-...\" crossorigin=\"anonymous\"` pada tag Blade `<script>`/`<link>` CDN.",
		"wordpress":    "Host library JS/CSS secara lokal atau tambahkan filter `script_loader_tag`/`style_loader_tag` untuk menyertakan SRI hash.",
		"ojs":          "Periksa theme OJS yang memuat library eksternal (jQuery/Font/CDN) dan tambahkan atribut `integrity` atau host lokal.",
		"codeigniter3": "Tambahkan `integrity` dan `crossorigin` pada template view header/footer untuk setiap CDN eksternal.",
		"go_fiber":     "Tambahkan `integrity` dan `crossorigin` pada template HTML atau bundle aset lokal.",
		"react":        "Bundle library lewat npm/Vite dibanding `<script>` CDN di `index.html`; jika memakai CDN, wajib sertakan SRI hash.",
		"express":      "Tambahkan SRI hash pada `<script>`/`<link>` eksternal di template EJS/Pug/HTML.",
	}
	sriProxy = map[string]string{
		"nginx":   "Kombinasikan dengan header `Content-Security-Policy` yang membatasi `script-src`/`style-src` ke domain tepercaya.",
		"apache2": "Terapkan `Content-Security-Policy` via `mod_headers` sebagai perlindungan berlapis terhadap CDN yang disusupi.",
		"haproxy": "Pastikan header `Content-Security-Policy` disisipkan pada respons HTML untuk membatasi sumber script eksternal.",
	}
)

func buildPlaybookCatalog() map[string]PlaybookEntry {
	entries := []PlaybookEntry{
		// Transport / TLS
		{
			RuleCode:         "TLS_NOT_HTTPS",
			Title:            "Website masih berjalan tanpa HTTPS",
			SummaryPlain:     "Akses website masih memakai HTTP biasa tanpa enkripsi TLS.",
			ImpactPlain:      "Password, cookie login, dan data pengguna dapat disadap atau diubah di jaringan.",
			RemediationSteps: "Pasang sertifikat TLS (mis. Let's Encrypt) dan arahkan semua trafik HTTP ke HTTPS.",
			StackGuidance:    tlsStack, ProxyGuidance: tlsProxy,
		},
		{
			RuleCode:         "TLS_WEAK_VERSION",
			Title:            "Versi TLS server sudah usang (< TLS 1.2)",
			SummaryPlain:     "Server masih menerima protokol lama seperti TLS 1.0 atau TLS 1.1.",
			ImpactPlain:      "Koneksi rentan terhadap serangan downgrade dan tidak memenuhi standar keamanan modern.",
			RemediationSteps: "Matikan TLS 1.0/1.1 dan hanya aktifkan TLS 1.2 serta TLS 1.3.",
			StackGuidance:    tlsStack, ProxyGuidance: tlsProxy,
		},
		{
			RuleCode:         "TLS_WEAK_CIPHER",
			Title:            "Cipher suite TLS lemah terdeteksi",
			SummaryPlain:     "Server memilih algoritma enkripsi lemah (RC4/3DES/CBC tua).",
			ImpactPlain:      "Kualitas enkripsi lalu lintas pengguna menurun drastis.",
			RemediationSteps: "Aktifkan cipher modern seperti AES-GCM atau CHACHA20-POLY1305.",
			StackGuidance:    tlsStack, ProxyGuidance: tlsProxy,
		},
		{
			RuleCode:         "TLS_CERT_EXPIRED",
			Title:            "Sertifikat TLS/SSL sudah kedaluwarsa",
			SummaryPlain:     "Masa berlaku sertifikat HTTPS telah lewat.",
			ImpactPlain:      "Browser menampilkan peringatan berbahaya dan pengunjung gagal mengakses situs.",
			RemediationSteps: "Perbarui sertifikat SSL/TLS segera dan aktifkan perpanjangan otomatis (certbot timer/cron).",
			StackGuidance:    tlsStack, ProxyGuidance: tlsProxy,
		},
		{
			RuleCode:         "TLS_CERT_EXPIRING_SOON",
			Title:            "Sertifikat TLS/SSL akan segera kedaluwarsa",
			SummaryPlain:     "Sisa masa berlaku sertifikat HTTPS tinggal kurang dari 14 hari.",
			ImpactPlain:      "Website berisiko down atau memunculkan peringatan keamanan jika gagal diperpanjang.",
			RemediationSteps: "Periksa job auto-renew (Certbot/ACME) dan lakukan perpanjangan manual bila perlu.",
			StackGuidance:    tlsStack, ProxyGuidance: tlsProxy,
		},
		{
			RuleCode:         "MIXED_CONTENT_RESOURCE",
			Title:            "Halaman HTTPS masih memuat aset HTTP (mixed content)",
			SummaryPlain:     "Ditemukan script, CSS, atau media berawalan `http://` di dalam halaman `https://`.",
			ImpactPlain:      "Aset yang tidak terenkripsi dapat diblokir browser atau dimodifikasi pihak ketiga.",
			RemediationSteps: "Ubah seluruh URL aset eksternal/internal menjadi `https://` atau path relatif.",
			StackGuidance:    tlsStack, ProxyGuidance: tlsProxy,
		},
		// Security Headers
		{
			RuleCode:         "HEADER_MISSING_CSP",
			Title:            "Header Content-Security-Policy belum dipasang",
			SummaryPlain:     "Browser tidak diberi aturan sumber script dan aset mana yang diizinkan.",
			ImpactPlain:      "Risiko injeksi XSS dan script judol pihak ketiga menjadi lebih tinggi.",
			RemediationSteps: "Terapkan CSP bertahap (mulai Report-Only) lalu aktifkan kebijakan ketat.",
			StackGuidance:    headerStack, ProxyGuidance: headerProxy,
		},
		{
			RuleCode:         "HEADER_MISSING_HSTS",
			Title:            "Header Strict-Transport-Security (HSTS) belum dipasang",
			SummaryPlain:     "Browser belum dipaksa selalu membuka domain melalui HTTPS.",
			ImpactPlain:      "Pengguna dapat diarahkan ke HTTP pada koneksi pertama di jaringan tidak aman.",
			RemediationSteps: "Tambahkan `Strict-Transport-Security: max-age=31536000; includeSubDomains` pada HTTPS.",
			StackGuidance:    headerStack, ProxyGuidance: headerProxy,
		},
		{
			RuleCode:         "HEADER_MISSING_XCTO",
			Title:            "Header X-Content-Type-Options: nosniff belum dipasang",
			SummaryPlain:     "Browser masih diizinkan menebak tipe konten file secara otomatis.",
			ImpactPlain:      "File upload tertentu dapat salah ditafsirkan sebagai script oleh browser lama.",
			RemediationSteps: "Set header `X-Content-Type-Options: nosniff`.",
			StackGuidance:    headerStack, ProxyGuidance: headerProxy,
		},
		{
			RuleCode:         "HEADER_MISSING_XFO",
			Title:            "Proteksi anti-clickjacking belum dipasang",
			SummaryPlain:     "Header `X-Frame-Options` atau CSP `frame-ancestors` tidak ditemukan.",
			ImpactPlain:      "Halaman berpotensi disematkan ke iframe situs penipuan untuk menipu klik pengguna.",
			RemediationSteps: "Tambahkan `X-Frame-Options: DENY` (atau `SAMEORIGIN`) dan direktif CSP `frame-ancestors`.",
			StackGuidance:    headerStack, ProxyGuidance: headerProxy,
		},
		{
			RuleCode:         "HEADER_MISSING_REFERRER_POLICY",
			Title:            "Header Referrer-Policy belum dipasang",
			SummaryPlain:     "Browser dapat mengirim URL lengkap saat pengguna mengklik tautan keluar.",
			ImpactPlain:      "Path sensitif atau parameter halaman berpotensi bocor lewat header `Referer`.",
			RemediationSteps: "Set `Referrer-Policy: strict-origin-when-cross-origin`.",
			StackGuidance:    headerStack, ProxyGuidance: headerProxy,
		},
		{
			RuleCode:         "HEADER_MISSING_PERMISSIONS_POLICY",
			Title:            "Header Permissions-Policy belum dikonfigurasi",
			SummaryPlain:     "Pembatasan fitur browser (kamera, mikrofon, geolokasi) belum ditulis eksplisit.",
			ImpactPlain:      "Hardening tambahan untuk menekan risiko penyalahgunaan fitur browser oleh script.",
			RemediationSteps: "Tambahkan header `Permissions-Policy` sesuai fitur yang memang digunakan.",
			StackGuidance:    headerStack, ProxyGuidance: headerProxy,
		},
		// Cookies
		{
			RuleCode:         "COOKIE_MISSING_SECURE",
			Title:            "Cookie belum memiliki atribut Secure",
			SummaryPlain:     "Cookie dapat ikut terkirim melalui koneksi HTTP tidak terenkripsi.",
			ImpactPlain:      "Session cookie berisiko disadap pada jaringan publik.",
			RemediationSteps: "Aktifkan atribut `Secure` pada seluruh cookie sesi/autentikasi.",
			StackGuidance:    cookieStack, ProxyGuidance: cookieProxy,
		},
		{
			RuleCode:         "COOKIE_MISSING_HTTPONLY",
			Title:            "Cookie belum memiliki atribut HttpOnly",
			SummaryPlain:     "Cookie dapat dibaca langsung melalui JavaScript di browser.",
			ImpactPlain:      "Jika terjadi XSS, session cookie mudah dicuri oleh script berbahaya.",
			RemediationSteps: "Tambahkan atribut `HttpOnly` pada cookie autentikasi.",
			StackGuidance:    cookieStack, ProxyGuidance: cookieProxy,
		},
		{
			RuleCode:         "COOKIE_MISSING_SAMESITE",
			Title:            "Cookie belum memiliki atribut SameSite",
			SummaryPlain:     "Cookie dapat ikut terkirim pada permintaan lintas situs tanpa batasan.",
			ImpactPlain:      "Meningkatkan risiko serangan CSRF terhadap aksi sensitif pengguna.",
			RemediationSteps: "Tambahkan `SameSite=Lax` atau `SameSite=Strict` pada cookie sesi.",
			StackGuidance:    cookieStack, ProxyGuidance: cookieProxy,
		},
		// CORS
		{
			RuleCode:         "CORS_REFLECTED_WITH_CREDENTIALS",
			Title:            "CORS memantulkan Origin sembarang dengan credentials aktif",
			SummaryPlain:     "Server menyetujui header `Origin` asing sekaligus mengizinkan cookie/token ikut dikirim.",
			ImpactPlain:      "Situs berbahaya dapat membaca data pribadi pengguna yang sedang login.",
			RemediationSteps: "Ganti reflection dinamis dengan allowlist domain resmi yang ketat.",
			StackGuidance:    corsStack, ProxyGuidance: corsProxy,
		},
		{
			RuleCode:         "CORS_ORIGIN_REFLECTION",
			Title:            "CORS memantulkan Origin tanpa allowlist ketat",
			SummaryPlain:     "Header `Access-Control-Allow-Origin` meniru nilai `Origin` dari pengirim.",
			ImpactPlain:      "Membuka akses data API ke domain luar yang tidak diizinkan.",
			RemediationSteps: "Validasi header `Origin` terhadap daftar domain resmi aplikasi.",
			StackGuidance:    corsStack, ProxyGuidance: corsProxy,
		},
		{
			RuleCode:         "CORS_WILDCARD_WITH_CREDENTIALS",
			Title:            "CORS menggabungkan wildcard (*) dengan Allow-Credentials",
			SummaryPlain:     "Konfigurasi CORS terlalu longgar dan berisiko membuka data antar-origin.",
			ImpactPlain:      "Berpotensi membuat endpoint sensitif dapat diakses dari domain lain.",
			RemediationSteps: "Hapus wildcard `*` dan tentukan origin resmi secara eksplisit.",
			StackGuidance:    corsStack, ProxyGuidance: corsProxy,
		},
		{
			RuleCode:         "CORS_WILDCARD_ORIGIN",
			Title:            "Header CORS mengizinkan semua domain (*)",
			SummaryPlain:     "Respons mengirim `Access-Control-Allow-Origin: *`.",
			ImpactPlain:      "Aman hanya untuk aset publik statis; berbahaya bila diterapkan pada endpoint data privat.",
			RemediationSteps: "Batasi CORS hanya untuk origin resmi pada API sensitif.",
			StackGuidance:    corsStack, ProxyGuidance: corsProxy,
		},
		// Exposure
		{
			RuleCode:         "EXPOSED_ENV_FILE",
			Title:            "File konfigurasi /.env dapat diakses publik",
			SummaryPlain:     "File rahasia lingkungan aplikasi merespons terbuka (HTTP 200).",
			ImpactPlain:      "Password database, API key, dan encryption key dapat langsung dicuri pihak luar.",
			RemediationSteps: "Blokir akses `/.env`, arahkan document root ke folder publik, dan rotasi seluruh secret segera.",
			StackGuidance:    exposureStack, ProxyGuidance: exposureProxy,
		},
		{
			RuleCode:         "EXPOSED_GIT_HEAD",
			Title:            "Folder repository /.git terekspos ke publik",
			SummaryPlain:     "File `/.git/HEAD` dapat diunduh langsung dari internet.",
			ImpactPlain:      "Source code dan riwayat kredensial lama berisiko direkonstruksi penyerang.",
			RemediationSteps: "Blokir akses `/.git` dan jangan menyimpan folder `.git` di web root.",
			StackGuidance:    exposureStack, ProxyGuidance: exposureProxy,
		},
		{
			RuleCode:         "EXPOSED_PHPINFO",
			Title:            "Halaman phpinfo.php terbuka untuk publik",
			SummaryPlain:     "Detail konfigurasi PHP server dapat dilihat siapa saja.",
			ImpactPlain:      "Memudahkan penyerang memetakan versi PHP, ekstensi, dan path internal server.",
			RemediationSteps: "Hapus file `phpinfo.php` dari server production.",
			StackGuidance:    exposureStack, ProxyGuidance: exposureProxy,
		},
		{
			RuleCode:         "EXPOSED_BACKUP_FILE",
			Title:            "File backup aplikasi/database dapat diunduh publik",
			SummaryPlain:     "Arsip cadangan (`.zip`/`.sql`) ditemukan berada di web root publik.",
			ImpactPlain:      "Seluruh data aplikasi, user, atau source code berisiko bocor.",
			RemediationSteps: "Pindahkan backup ke storage privat di luar web root dan blokir ekstensi arsip.",
			StackGuidance:    exposureStack, ProxyGuidance: exposureProxy,
		},
		{
			RuleCode:         "DIRECTORY_LISTING_ENABLED",
			Title:            "Daftar isi folder (directory listing) terbuka",
			SummaryPlain:     "Web server menampilkan isi direktori secara langsung.",
			ImpactPlain:      "Mempermudah pencarian file lama, skrip debug, atau arsip backup.",
			RemediationSteps: "Matikan autoindex pada konfigurasi web server.",
			StackGuidance:    exposureStack, ProxyGuidance: exposureProxy,
		},
		// Content / Integrity / Errors
		{
			RuleCode:         "MISSING_SRI_INTEGRITY",
			Title:            "Resource eksternal belum memakai Subresource Integrity (SRI)",
			SummaryPlain:     "Tag `<script>` atau `<link rel=\"stylesheet\">` lintas origin tidak memiliki atribut `integrity`.",
			ImpactPlain:      "Jika CDN disusupi, kode berbahaya langsung dijalankan browser pengunjung.",
			RemediationSteps: "Tambahkan atribut `integrity=\"sha384-...\"` dan `crossorigin=\"anonymous\"`, atau host aset secara lokal.",
			StackGuidance:    sriStack, ProxyGuidance: sriProxy,
		},
		{
			RuleCode:         "VERBOSE_ERROR_EXPOSED",
			Title:            "Detail error/debug server bocor ke pengunjung",
			SummaryPlain:     "Halaman menampilkan indikator debug, warning PHP, SQLSTATE, atau stack trace.",
			ImpactPlain:      "Membantu penyerang mengetahui struktur kode, path folder, dan jenis database.",
			RemediationSteps: "Matikan mode debug pada environment production dan tampilkan pesan error umum saja.",
			StackGuidance:    errorStack, ProxyGuidance: errorProxy,
		},
		// Anti-Judol & Behavior
		{
			RuleCode:         "JUDOL_CONTENT_DETECTED",
			Title:            "Indikasi sisipan konten judol atau spam pada halaman",
			SummaryPlain:     "Skor akumulatif kata kunci judol/slot/togel/spam melewati ambang aman.",
			ImpactPlain:      "Domain berisiko turun reputasi di Google dan pengunjung diarahkan ke situs ilegal/phishing.",
			RemediationSteps: "Audit template, database, plugin/theme, serta akses admin/FTP/SSH; bersihkan sisipan dan rotasi kredensial.",
			StackGuidance:    judolStack, ProxyGuidance: judolProxy,
		},
		{
			RuleCode:         "HIDDEN_EXTERNAL_LINK",
			Title:            "Ditemukan tautan eksternal tersembunyi",
			SummaryPlain:     "Ada elemen `<a>` menuju domain luar yang disembunyikan dengan CSS/atribut tersembunyi.",
			ImpactPlain:      "Teknik ini umum digunakan untuk menyuntikkan backlink judol atau SEO spam tanpa disadari admin.",
			RemediationSteps: "Hapus tautan asing yang tidak dikenal dan periksa celah masuk pada file/plugin/upload.",
			StackGuidance:    judolStack, ProxyGuidance: judolProxy,
		},
		{
			RuleCode:         "HIDDEN_EXTERNAL_IFRAME",
			Title:            "Ditemukan iframe eksternal tersembunyi",
			SummaryPlain:     "Ada elemen `<iframe>` kecil/tersembunyi yang memuat domain luar.",
			ImpactPlain:      "Berisiko menyisipkan konten spam, iklan ilegal, atau phishing tersembunyi.",
			RemediationSteps: "Hapus iframe tidak dikenal, perketat CSP `frame-src`, dan audit perubahan template terbaru.",
			StackGuidance:    judolStack, ProxyGuidance: judolProxy,
		},
		{
			RuleCode:         "CROSS_ORIGIN_HTTP_REDIRECT",
			Title:            "Redirect HTTP otomatis menuju domain asing",
			SummaryPlain:     "Server merespons HTTP `3xx` ke origin eksternal atau mengirim header `Location` tidak valid.",
			ImpactPlain:      "Pengunjung dapat langsung dialihkan ke situs judol atau phishing.",
			RemediationSteps: "Periksa aturan redirect pada aplikasi dan reverse proxy; hapus target yang tidak resmi.",
			StackGuidance:    judolStack, ProxyGuidance: judolProxy,
		},
		{
			RuleCode:         "REDIRECT_CHAIN_DETECTED",
			Title:            "Rantai redirect bertingkat atau loop terdeteksi",
			SummaryPlain:     "Terjadi redirect berulang, melebihi 5 lompatan, atau membentuk loop.",
			ImpactPlain:      "Memperlambat akses, menggagalkan kunjungan, dan bisa menyembunyikan URL tujuan akhir.",
			RemediationSteps: "Sederhanakan aturan redirect agar langsung mengarah ke URL final.",
			StackGuidance:    judolStack, ProxyGuidance: judolProxy,
		},
		{
			RuleCode:         "META_REFRESH_EXTERNAL_REDIRECT",
			Title:            "Tag meta refresh mengarahkan ke domain asing",
			SummaryPlain:     "Halaman memuat `<meta http-equiv=\"refresh\">` menuju origin eksternal.",
			ImpactPlain:      "Pengunjung dapat dialihkan otomatis ke halaman judol/phishing tanpa klik.",
			RemediationSteps: "Hapus tag meta refresh yang tidak sah dari template HTML dan audit file yang berubah.",
			StackGuidance:    judolStack, ProxyGuidance: judolProxy,
		},
		{
			RuleCode:         "JS_EXTERNAL_REDIRECT",
			Title:            "Script inline mengarahkan pengunjung ke domain asing",
			SummaryPlain:     "Ditemukan pola JavaScript redirect statis menuju origin eksternal.",
			ImpactPlain:      "Umum digunakan sebagai injeksi pengalihan otomatis ke situs judol atau phishing.",
			RemediationSteps: "Audit script inline dan template sumber; bersihkan kode redirect asing serta rotasi kredensial.",
			StackGuidance:    judolStack, ProxyGuidance: judolProxy,
		},
		{
			RuleCode:         "CLOAKING_DETECTED",
			Title:            "Indikasi Googlebot cloaking pada halaman",
			SummaryPlain:     "Website menyajikan konten berbeda ke Googlebot dibandingkan pengunjung biasa.",
			ImpactPlain:      "Teknik cloaking sering menyembunyikan halaman judol agar hanya diindeks mesin pencari.",
			RemediationSteps: "Audit kode `index.php`/`.htaccess`/middleware terhadap pengecekan `User-Agent`, bersihkan backdoor, dan rotasi kredensial.",
			StackGuidance:    judolStack, ProxyGuidance: judolProxy,
		},
		{
			RuleCode:         "BASELINE_CHANGED",
			Title:            "Perubahan halaman terdeteksi terhadap baseline disetujui",
			SummaryPlain:     "Hash konten, judul, script eksternal, atau domain outbound berubah dari baseline resmi.",
			ImpactPlain:      "Perubahan di luar jadwal rilis bisa menandakan defacement atau injeksi spam/script berbahaya.",
			RemediationSteps: "Verifikasi apakah perubahan berasal dari rilis resmi. Jika tidak, pulihkan dari backup bersih; jika resmi, setujui baseline baru.",
			StackGuidance:    judolStack, ProxyGuidance: judolProxy,
		},
	}

	catalog := make(map[string]PlaybookEntry, len(entries))
	for _, e := range entries {
		catalog[e.RuleCode] = e
	}
	return catalog
}

var playbookCatalog = buildPlaybookCatalog()

// PlaybookCatalog returns a shallow copy of the plain-Indonesian Phase 2 playbook catalog.
func PlaybookCatalog() map[string]PlaybookEntry {
	out := make(map[string]PlaybookEntry, len(playbookCatalog))
	for k, v := range playbookCatalog {
		out[k] = v
	}
	return out
}

// ResolvePlaybook builds stack- and proxy-specific remediation instructions for a finding rule_code.
func ResolvePlaybook(ruleCode, appStack, proxyType string, fallbackTitle, fallbackSummary, fallbackImpact, fallbackSteps string) PlaybookResolution {
	stack := strings.ToLower(strings.TrimSpace(appStack))
	if stack == "" {
		stack = "other"
	}
	proxy := strings.ToLower(strings.TrimSpace(proxyType))
	if proxy == "" {
		proxy = "none"
	}
	entry, ok := playbookCatalog[strings.ToUpper(strings.TrimSpace(ruleCode))]
	if !ok {
		return PlaybookResolution{
			RuleCode:         ruleCode,
			Title:            fallbackTitle,
			SummaryPlain:     fallbackSummary,
			ImpactPlain:      fallbackImpact,
			RemediationSteps: fallbackSteps,
			AppStack:         stack,
			StackGuidance:    "Terapkan langkah perbaikan sesuai arsitektur aplikasi Anda dan lakukan scan ulang setelah perbaikan.",
			ProxyType:        proxy,
			ProxyGuidance:    "Pastikan reverse proxy/firewall ikut memblokir akses sensitif dan menambahkan header keamanan.",
		}
	}
	stackNote := entry.StackGuidance[stack]
	if stackNote == "" {
		stackNote = entry.RemediationSteps
	}
	proxyNote := entry.ProxyGuidance[proxy]
	if proxyNote == "" {
		proxyNote = "Jika memakai reverse proxy (Nginx/Apache2/HAProxy), terapkan hardening tambahan di lapisan proxy."
	}
	return PlaybookResolution{
		RuleCode:         entry.RuleCode,
		Title:            entry.Title,
		SummaryPlain:     entry.SummaryPlain,
		ImpactPlain:      entry.ImpactPlain,
		RemediationSteps: entry.RemediationSteps,
		AppStack:         stack,
		StackGuidance:    stackNote,
		ProxyType:        proxy,
		ProxyGuidance:    proxyNote,
	}
}
