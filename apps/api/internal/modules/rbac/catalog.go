package rbac

// PermissionDefinition is one permission maintained by the application catalog.
type PermissionDefinition struct {
	Code        string
	Name        string
	Description string
}

// PermissionCatalog is inserted idempotently by the explicit bootstrap/seed command.
var PermissionCatalog = []PermissionDefinition{
	// Core Auth, Users & RBAC
	{Code: "users.read", Name: "Lihat pengguna", Description: "Melihat daftar dan detail pengguna."},
	{Code: "users.create", Name: "Buat pengguna", Description: "Membuat akun pengguna baru."},
	{Code: "users.update", Name: "Ubah pengguna", Description: "Mengubah profil, status, atau password pengguna."},
	{Code: "users.delete", Name: "Hapus pengguna", Description: "Menghapus pengguna secara soft delete."},
	{Code: "roles.read", Name: "Lihat role", Description: "Melihat daftar role."},
	{Code: "roles.create", Name: "Buat role", Description: "Membuat role non-sistem."},
	{Code: "roles.update", Name: "Ubah role", Description: "Mengubah role non-sistem."},
	{Code: "roles.delete", Name: "Hapus role", Description: "Menghapus role non-sistem."},
	{Code: "roles.assign", Name: "Tetapkan role", Description: "Mengubah assignment role pengguna."},
	{Code: "permissions.read", Name: "Lihat permission", Description: "Melihat katalog permission."},
	{Code: "permissions.assign", Name: "Tetapkan permission", Description: "Mengubah permission sebuah role."},

	// Kedavra — Assets & Ownership Verification
	{Code: "assets.read", Name: "Lihat asset", Description: "Melihat daftar dan detail website/aplikasi target."},
	{Code: "assets.create", Name: "Tambah asset", Description: "Mendaftarkan website/aplikasi target baru."},
	{Code: "assets.update", Name: "Ubah asset", Description: "Mengubah informasi, stack, atau proxy asset."},
	{Code: "assets.delete", Name: "Hapus asset", Description: "Menghapus asset secara soft delete."},
	{Code: "assets.verify", Name: "Verifikasi asset", Description: "Membuat challenge dan memverifikasi kepemilikan domain."},
	{Code: "assets.approve_active", Name: "Setujui scan aktif", Description: "Memberikan izin tertulis untuk scan aktif pada asset."},

	// Kedavra — Scans & Findings
	{Code: "scans.read", Name: "Lihat scan", Description: "Melihat riwayat, progres, dan detail hasil scan."},
	{Code: "scans.create", Name: "Mulai scan", Description: "Menjalankan job scan pada asset terverifikasi."},
	{Code: "scans.cancel", Name: "Batalkan scan", Description: "Membatalkan job scan yang sedang antre atau berjalan."},
	{Code: "findings.read", Name: "Lihat temuan", Description: "Melihat daftar dan detail temuan keamanan."},
	{Code: "findings.update", Name: "Ubah status temuan", Description: "Mengubah status, assignment, atau triase temuan."},
	{Code: "findings.comment", Name: "Komentar temuan", Description: "Menambahkan catatan diskusi dan bukti pada temuan."},

	// Kedavra — Anti-Judol Rules & Baselines
	{Code: "rules.read", Name: "Lihat aturan judol", Description: "Melihat daftar kamus keyword anti-judol."},
	{Code: "rules.manage", Name: "Kelola aturan judol", Description: "Menambah, mengubah, atau menonaktifkan keyword rules."},
	{Code: "baselines.read", Name: "Lihat baseline", Description: "Melihat snapshot baseline halaman web."},
	{Code: "baselines.manage", Name: "Kelola baseline", Description: "Menyetujui atau mengganti baseline halaman web."},

	// Kedavra — Optional Local AI, OWASP Checklist & Grey-Box
	{Code: "ai.read", Name: "Lihat analisis AI", Description: "Melihat hasil anotasi opsional AI lokal (Ollama)."},
	{Code: "ai.analyze", Name: "Jalankan analisis AI", Description: "Memicu analisis opsional AI lokal (Ollama)."},
	{Code: "assessments.read", Name: "Lihat assessment OWASP", Description: "Melihat checklist assessment OWASP Top 10:2025."},
	{Code: "assessments.manage", Name: "Kelola assessment OWASP", Description: "Mengisi checklist OWASP dan mempromosikan temuan manual."},
	{Code: "greybox.manage", Name: "Kelola auth grey-box", Description: "Mengelola profil autentikasi akun test sementara."},

	// Kedavra — White-Box, Supply Chain & Reports
	{Code: "dependencies.scan", Name: "Audit dependency", Description: "Mengunggah manifest lockfile untuk audit CVE."},
	{Code: "whitebox.read", Name: "Lihat hasil white-box", Description: "Melihat riwayat dan ringkasan scan white-box."},
	{Code: "whitebox.manage", Name: "Jalankan audit white-box", Description: "Mengelola input config redacted, log, dan ZIP white-box."},
	{Code: "repositories.manage", Name: "Kelola repository Git", Description: "Menghubungkan atau mencabut repo Git read-only."},
	{Code: "reports.read", Name: "Lihat laporan", Description: "Melihat dan mengunduh laporan keamanan."},
	{Code: "reports.generate", Name: "Buat laporan", Description: "Men-generate laporan keamanan Markdown/HTML/PDF."},

	// Kedavra — Monitoring, Alerts & Audit Logs
	{Code: "schedules.read", Name: "Lihat jadwal scan", Description: "Melihat konfigurasi jadwal scan otomatis."},
	{Code: "schedules.manage", Name: "Kelola jadwal scan", Description: "Membuat, mengubah, atau menghentikan jadwal scan."},
	{Code: "notifications.read", Name: "Lihat notifikasi", Description: "Melihat channel notifikasi dan log pengiriman."},
	{Code: "notifications.manage", Name: "Kelola notifikasi", Description: "Mengatur channel notifikasi terenkripsi dan test alert."},
	{Code: "audit_logs.read", Name: "Lihat audit log", Description: "Melihat riwayat audit aktivitas keamanan sistem."},
}
