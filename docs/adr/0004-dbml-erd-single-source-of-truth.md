# ADR-0004: Format DBML (`docs/schema.dbml`) sebagai Single Source of Truth ERD

- **Status:** Accepted
- **Tanggal:** 2027-01-01

## Konteks
ERD harus mudah divisualisasikan dan dibagikan menggunakan `dbdiagram.io` serta tetap sinkron dengan migrasi database PostgreSQL (Goose).

## Keputusan
Menyimpan skema ERD kanonis di `docs/schema.dbml` (DBML PostgreSQL dengan `Enum`, `TableGroup`, `Ref`, dan `Note` untuk constraint/partial index yang tidak direpresentasikan langsung oleh DBML). `docs/ERD.md` berfungsi sebagai panduan pendamping.

## Konsekuensi
Setiap migrasi baru di `apps/api/migrations/` wajib diikuti pembaruan `docs/schema.dbml` pada commit yang sama.
