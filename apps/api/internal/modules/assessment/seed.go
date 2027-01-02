package assessment

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm/clause"
)

// DefaultOWASP2025Templates returns the 17 plain-Indonesian guided checklist items
// defined in docs/OWASP_MAPPING.md.
func DefaultOWASP2025Templates() []ChecklistTemplate {
	return []ChecklistTemplate{
		{
			ItemCode: "A01-01", OWASPCategory: "A01:2025", Mode: "grey_box", DefaultSeverity: "high", SortOrder: 1,
			Title:           "Perlindungan IDOR (akses data antar user)",
			QuestionPlain:   "Apakah user biasa tidak bisa melihat/mengubah data user lain hanya dengan mengganti ID di URL atau API (IDOR)?",
			HowToVerify:     "Login dengan dua akun uji berbeda (User A dan User B). Buka halaman detail data milik User A, salin ID-nya, lalu coba akses ID tersebut memakai sesi User B (URL browser maupun API). Pastikan server membalas 403 Forbidden atau 404 Not Found.",
			RemediationHint: "Selalu periksa kepemilikan data (asset/user_id) di sisi server pada setiap query baca, ubah, dan hapus. Jangan hanya mengandalkan penyembunyian tombol di UI.",
		},
		{
			ItemCode: "A01-02", OWASPCategory: "A01:2025", Mode: "grey_box", DefaultSeverity: "high", SortOrder: 2,
			Title:           "Proteksi halaman dan endpoint admin",
			QuestionPlain:   "Apakah halaman/endpoint admin menolak akses (403) saat dibuka akun non-admin atau tanpa login?",
			HowToVerify:     "Coba buka URL panel admin atau endpoint manajemen user/pengaturan menggunakan browser incognito (tanpa login) dan menggunakan akun biasa (non-admin). Pastikan selalu ditolak dengan redirect login (401) atau 403 Forbidden.",
			RemediationHint: "Pasang middleware autentikasi dan pengecekan role/permission di level route server untuk setiap endpoint admin, termasuk API AJAX/JSON.",
		},
		{
			ItemCode: "A01-03", OWASPCategory: "A01:2025", Mode: "grey_box", DefaultSeverity: "high", SortOrder: 3,
			Title:           "Proteksi SSRF pada fitur ambil URL eksternal",
			QuestionPlain:   "Jika aplikasi punya fitur ambil URL / webhook / export PDF dari link, apakah sudah memblokir alamat internal (localhost, 10.x, 169.254.169.254)?",
			HowToVerify:     "Periksa apakah aplikasi memiliki input URL (preview link, webhook, import gambar, export PDF). Jika ada, konfirmasi ke developer atau cek konfigurasi kode bahwa skema non-HTTP(S) dan IP privat/loopback/metadata cloud diblokir sebelum request dikirim.",
			RemediationHint: "Gunakan HTTP client aman yang memvalidasi DNS & IP tujuan (tolak loopback, privat, link-local) serta membatasi redirect lintas origin.",
		},
		{
			ItemCode: "A02-01", OWASPCategory: "A02:2025", Mode: "black_box", DefaultSeverity: "high", SortOrder: 4,
			Title:           "Penghapusan akun default/demo/testing",
			QuestionPlain:   "Apakah akun bawaan/demo/testing sudah dihapus atau diganti password kuat di server production?",
			HowToVerify:     "Periksa daftar user aktif di aplikasi, CMS (WordPress/OJS), database, atau panel admin server. Pastikan tidak ada akun seperti admin/admin, test/test, demo, atau akun mantan staf yang masih aktif.",
			RemediationHint: "Nonaktifkan atau hapus seluruh akun demo/bawaan, ganti password dengan kata sandi panjang unik (password manager), dan terapkan prinsip least privilege.",
		},
		{
			ItemCode: "A03-01", OWASPCategory: "A03:2025", Mode: "white_box", DefaultSeverity: "medium", SortOrder: 5,
			Title:           "Sumber resmi dan jadwal update plugin/library",
			QuestionPlain:   "Apakah seluruh plugin/tema/library berasal dari sumber resmi dan rutin diperbarui?",
			HowToVerify:     "Cek daftar plugin/tema (terutama WordPress/OJS) atau package utama (composer.json/package.json/go.mod). Pastikan tidak ada plugin bajakan/nulled dan ada jadwal update keamanan rutin minimal bulanan.",
			RemediationHint: "Hapus plugin/tema tidak resmi atau tidak lagi dirawat, pasang dari repositori resmi, dan jadwalkan pembaruan keamanan berkala.",
		},
		{
			ItemCode: "A03-02", OWASPCategory: "A03:2025", Mode: "white_box", DefaultSeverity: "medium", SortOrder: 6,
			Title:           "Audit dependency melalui lockfile",
			QuestionPlain:   "Apakah file lock dependency (composer.lock, package-lock.json, go.sum) sudah diaudit dari library rentan?",
			HowToVerify:     "Jalankan audit dependency sesuai stack (npm audit, composer audit, govulncheck, atau pip-audit) atau unggah lockfile di modul White-Box Kedavra. Pastikan tidak ada kerentanan kritis/tinggi tanpa rencana perbaikan.",
			RemediationHint: "Upgrade package yang memiliki CVE diketahui, commit lockfile terbaru ke repository, dan aktifkan pemeriksaan otomatis pada CI/CD.",
		},
		{
			ItemCode: "A04-01", OWASPCategory: "A04:2025", Mode: "white_box", DefaultSeverity: "critical", SortOrder: 7,
			Title:           "Hash password kuat & keamanan file backup DB",
			QuestionPlain:   "Apakah password disimpan menggunakan hash aman (Argon2id/bcrypt) dan backup database tidak disimpan terbuka di web root?",
			HowToVerify:     "Cek konfigurasi auth aplikasi (Laravel Hash/bcrypt/Argon2, Go bcrypt/argon2, bukan MD5/SHA1 polos). Pastikan file dump (.sql, .zip, .bak) tidak berada di folder public/ atau htdocs/ yang dapat diunduh publik.",
			RemediationHint: "Gunakan Argon2id atau bcrypt untuk password, pindahkan semua backup ke storage privat terenkripsi di luar web root, dan hapus file backup lama dari folder publik.",
		},
		{
			ItemCode: "A05-01", OWASPCategory: "A05:2025", Mode: "white_box", DefaultSeverity: "critical", SortOrder: 8,
			Title:           "Query database memakai prepared statement",
			QuestionPlain:   "Apakah semua query database memakai prepared statement/parameterized query (tanpa penggabungan string input user)?",
			HowToVerify:     "Tinjau bagian kode yang menerima input pencarian, filter, atau parameter URL lalu menjalankan query SQL (terutama CodeIgniter 3, PHP native, raw query Laravel/Express). Pastikan tidak ada konkatenasi string langsung ke SQL.",
			RemediationHint: "Gunakan ORM atau prepared statement/parameter binding di semua query database. Hindari merakit query SQL dengan menggabungkan variabel request.",
		},
		{
			ItemCode: "A05-02", OWASPCategory: "A05:2025", Mode: "white_box", DefaultSeverity: "high", SortOrder: 9,
			Title:           "Escaping output HTML untuk mencegah XSS",
			QuestionPlain:   "Apakah input yang ditampilkan kembali ke halaman HTML sudah di-escape untuk mencegah XSS?",
			HowToVerify:     "Cari tempat output mentah pada template (mis. Blade `{!! ... !!}`, React `dangerouslySetInnerHTML`, PHP `echo $_GET[...]`). Pastikan teks yang berasal dari pengguna di-escape atau disanitasi dengan allowlist ketat.",
			RemediationHint: "Gunakan output escaping bawaan framework (Blade `{{ }}`, React JSX biasa) dan sanitasi HTML dengan parser ketat jika benar-benar harus menerima rich text.",
		},
		{
			ItemCode: "A06-01", OWASPCategory: "A06:2025", Mode: "black_box", DefaultSeverity: "medium", SortOrder: 10,
			Title:           "Rate limit pada login, registrasi, lupa password, dan OTP",
			QuestionPlain:   "Apakah endpoint login, registrasi, lupa password, dan OTP memiliki pembatasan percobaan (rate limit / CAPTCHA)?",
			HowToVerify:     "Konfirmasi adanya rate limiter di aplikasi/reverse proxy (Nginx/HAProxy/Cloudflare) pada halaman login, reset password, dan verifikasi OTP. Uji secukupnya di lingkungan staging bahwa permintaan beruntun dibatasi (429/CAPTCHA).",
			RemediationHint: "Terapkan rate limiting per IP dan per akun pada seluruh endpoint autentikasi/OTP serta batasi masa berlaku dan jumlah percobaan kode OTP.",
		},
		{
			ItemCode: "A06-02", OWASPCategory: "A06:2025", Mode: "white_box", DefaultSeverity: "high", SortOrder: 11,
			Title:           "Validasi upload file & penyimpanan non-eksekusi",
			QuestionPlain:   "Apakah fitur upload file memvalidasi tipe/ekstensi/ukuran asli file dan menyimpannya di luar folder yang bisa dieksekusi script?",
			HowToVerify:     "Cek alur upload (foto profil, dokumen, lampiran). Pastikan server memvalidasi ekstensi allowlist, MIME type asli, dan batas ukuran, mengganti nama file secara acak, serta mematikan eksekusi PHP/script di folder upload.",
			RemediationHint: "Simpan file upload di object storage atau folder non-eksekusi di luar web root, nonaktifkan eksekusi PHP di Nginx/Apache untuk folder uploads, dan gunakan nama file acak (UUID).",
		},
		{
			ItemCode: "A07-01", OWASPCategory: "A07:2025", Mode: "grey_box", DefaultSeverity: "high", SortOrder: 12,
			Title:           "MFA akun admin & invalidasi sesi saat logout",
			QuestionPlain:   "Apakah akun admin/penting wajib memakai MFA/2FA dan sesi benar-benar berakhir di server saat logout?",
			HowToVerify:     "Coba login akun admin (cek apakah diminta MFA/OTP). Setelah login, catat sesi/token lalu klik Logout. Pastikan sesi/token lama tidak lagi dapat digunakan untuk memanggil API atau membuka halaman privat.",
			RemediationHint: "Wajibkan MFA/2FA untuk seluruh akun admin dan staf penting, cabut sesi/refresh token di sisi server saat logout, serta terapkan idle timeout yang wajar.",
		},
		{
			ItemCode: "A07-02", OWASPCategory: "A07:2025", Mode: "grey_box", DefaultSeverity: "medium", SortOrder: 13,
			Title:           "Proteksi lockout atau alert percobaan login gagal",
			QuestionPlain:   "Apakah ada proteksi penguncian sementara / alert setelah percobaan login gagal berulang kali?",
			HowToVerify:     "Tinjau kebijakan autentikasi atau uji di staging dengan beberapa kali salah password pada akun uji. Pastikan ada penundaan/lockout sementara serta pencatatan di log keamanan.",
			RemediationHint: "Aktifkan penguncian akun sementara atau backoff eksponensial setelah beberapa kegagalan login, dan kirim notifikasi ke admin jika terdeteksi pola brute-force.",
		},
		{
			ItemCode: "A08-01", OWASPCategory: "A08:2025", Mode: "white_box", DefaultSeverity: "medium", SortOrder: 14,
			Title:           "Integritas proses deploy dan update aplikasi",
			QuestionPlain:   "Apakah proses deploy/update aplikasi dan plugin punya verifikasi integritas serta tidak sembarangan mengeksekusi file dari internet?",
			HowToVerify:     "Cek skrip deploy/CI-CD dan kebiasaan operasional tim. Pastikan kode berasal dari repository terkontrol (branch protected), tidak ada `curl ... | bash` tanpa verifikasi, dan akses SSH/deploy dibatasi.",
			RemediationHint: "Gunakan deployment otomatis dari Git terverifikasi, aktifkan branch protection/review kode, dan verifikasi checksum/signature untuk artefak eksternal.",
		},
		{
			ItemCode: "A09-01", OWASPCategory: "A09:2025", Mode: "white_box", DefaultSeverity: "medium", SortOrder: 15,
			Title:           "Audit log aktivitas penting tanpa membocorkan secret",
			QuestionPlain:   "Apakah aplikasi target mencatat aktivitas penting (login gagal, ubah role, hapus data) tanpa menulis password/token ke log?",
			HowToVerify:     "Periksa sample log aplikasi (mis. Laravel log / access log) di staging. Pastikan event penting (login gagal, perubahan admin, hapus data) tercatat lengkap dengan timestamp & aktor, sementara password/token/cookie tidak tercetak.",
			RemediationHint: "Tambahkan audit logging terstruktur untuk aksi sensitif dan terapkan redaksi otomatis pada field password, token, cookie, dan secret sebelum menulis log.",
		},
		{
			ItemCode: "A09-02", OWASPCategory: "A09:2025", Mode: "white_box", DefaultSeverity: "medium", SortOrder: 16,
			Title:           "Alerting cepat ke tim IT saat terjadi anomali",
			QuestionPlain:   "Apakah tim IT menerima notifikasi cepat saat terjadi lonjakan error, login mencurigakan, atau perubahan file web?",
			HowToVerify:     "Tanyakan atau cek kanal pemantauan (Telegram/email/webhook monitoring). Pastikan ada ambang alert untuk error 5xx tinggi, lonjakan login gagal, serta indikasi defacement/perubahan file inti.",
			RemediationHint: "Integrasikan alerting real-time ke kanal operasional tim IT dan lakukan uji kirim notifikasi secara berkala.",
		},
		{
			ItemCode: "A10-01", OWASPCategory: "A10:2025", Mode: "white_box", DefaultSeverity: "high", SortOrder: 17,
			Title:           "Fail-closed & halaman error ramah tanpa stack trace",
			QuestionPlain:   "Apakah saat terjadi error atau gangguan layanan eksternal, aplikasi tetap fail-closed (tidak otomatis meloloskan akses) dan menampilkan pesan ramah tanpa detail stack trace?",
			HowToVerify:     "Tinjau konfigurasi produksi (`APP_DEBUG=false`, `display_errors=Off`) dan alur pengecekan autentikasi/otorisasi saat exception terjadi (mis. Redis/DB timeout). Pastikan sistem menolak akses secara aman dan tidak membocorkan stack trace.",
			RemediationHint: "Pastikan blok error/exception mengembalikan penolakan akses (fail-closed), tetapkan timeout pada panggilan eksternal, dan tampilkan halaman error umum sambil mencatat detail hanya di log internal.",
		},
	}
}

// SeedDefaultTemplates upserts the 17 OWASP Top 10:2025 checklist templates idempotently.
func (r *Repository) SeedDefaultTemplates(ctx context.Context) (int, error) {
	now := time.Now().UTC()
	items := DefaultOWASP2025Templates()
	for _, tpl := range items {
		tpl.ID = uuid.NewSHA1(uuid.NameSpaceOID, []byte("kedavra:"+FrameworkOWASP2025+":"+tpl.ItemCode))
		tpl.Framework = FrameworkOWASP2025
		tpl.IsActive = true
		tpl.CreatedAt = now
		tpl.UpdatedAt = now
		if err := r.db.WithContext(ctx).Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "framework"}, {Name: "item_code"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"mode", "owasp_category", "title", "question_plain", "how_to_verify",
				"remediation_hint", "default_severity", "sort_order", "is_active", "updated_at",
			}),
		}).Create(&tpl).Error; err != nil {
			return 0, fmt.Errorf("seed checklist template %s: %w", tpl.ItemCode, err)
		}
	}
	return len(items), nil
}
