# ADR-0001: Monorepo dengan Go Fiber Starter Kit & React Starter Kit

- **Status:** Accepted
- **Tanggal:** 2027-01-01

## Konteks
Kedavra dikembangkan secara bertahap dengan bantuan AI agent dan cross-review menggunakan model kedua. Diperlukan fondasi siap pakai untuk REST API, autentikasi JWT+Redis, RBAC, job queue asinkron, dan UI modern yang mudah di-review.

## Keputusan
Menggabungkan `fiber-starter-kit` ke `apps/api/` dan `react-starter-kit` ke `apps/web/` dalam satu monorepo di `/home/bmafazi/code/personal/kedavra` (`https://github.com/burhanbur/kedavra.git`) tanpa menyalin histori `.git` lama.

## Konsekuensi
- Satu commit menyinkronkan kontrak API, backend, frontend, dan `docs/`.
- Cross-review via `git diff` jauh lebih mudah.
- Module Go di-rename ke `github.com/bmafazi/kedavra/apps/api`.
