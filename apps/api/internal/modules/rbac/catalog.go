package rbac

// PermissionDefinition is one permission maintained by the application catalog.
type PermissionDefinition struct {
	Code        string
	Name        string
	Description string
}

// PermissionCatalog is inserted idempotently by the explicit bootstrap command.
var PermissionCatalog = []PermissionDefinition{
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
}
