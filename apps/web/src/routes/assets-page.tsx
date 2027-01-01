import { Link, useNavigate } from '@tanstack/react-router'
import { Plus, Search } from 'lucide-react'
import { useState } from 'react'
import { AppShell } from '@/components/layout/app-shell'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  APP_STACK_OPTIONS,
  AssetTable,
  ENVIRONMENT_OPTIONS,
  useAssets,
  useDeleteAsset,
  type AppStack,
  type Asset,
  type AssetEnvironment,
} from '@/features/assets'

const filterSelectClass =
  'h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 shadow-sm outline-none focus-visible:border-indigo-500 focus-visible:ring-2 focus-visible:ring-indigo-500/20'

export function AssetsPage() {
  const navigate = useNavigate()
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState('')
  const [environment, setEnvironment] = useState<AssetEnvironment | ''>('')
  const [appStack, setAppStack] = useState<AppStack | ''>('')

  const query = useAssets({
    page,
    per_page: 20,
    search,
    environment,
    app_stack: appStack,
  })
  const deleteMutation = useDeleteAsset()

  function handleDelete(asset: Asset) {
    if (!window.confirm(`Hapus website "${asset.name}" (${asset.hostname})?`)) {
      return
    }
    deleteMutation.mutate(asset.id)
  }

  return (
    <AppShell onLogout={() => void navigate({ to: '/login', replace: true })}>
      <section className="space-y-6" aria-labelledby="assets-heading">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <p className="text-sm font-medium text-indigo-600">
              Asset Registry
            </p>
            <h1
              id="assets-heading"
              className="mt-1 text-2xl font-bold tracking-tight text-slate-950"
            >
              Daftar Website & Aplikasi
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              Kelola target audit keamanan lengkap dengan stack aplikasi dan
              reverse proxy.
            </p>
          </div>
          <Button asChild>
            <Link to="/assets/new">
              <Plus className="size-4" aria-hidden />
              Tambah Website
            </Link>
          </Button>
        </div>

        <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <Search
              className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-slate-400"
              aria-hidden
            />
            <Input
              className="pl-9"
              placeholder="Cari nama atau hostname..."
              value={search}
              onChange={(event) => {
                setSearch(event.target.value)
                setPage(1)
              }}
            />
          </div>
          <select
            aria-label="Filter environment"
            className={filterSelectClass}
            value={environment}
            onChange={(event) => {
              setEnvironment(event.target.value as AssetEnvironment | '')
              setPage(1)
            }}
          >
            <option value="">Semua Environment</option>
            {ENVIRONMENT_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter stack aplikasi"
            className={filterSelectClass}
            value={appStack}
            onChange={(event) => {
              setAppStack(event.target.value as AppStack | '')
              setPage(1)
            }}
          >
            <option value="">Semua Stack</option>
            {APP_STACK_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        {query.isLoading ? (
          <div className="rounded-2xl border border-slate-200 bg-white px-6 py-12 text-center text-sm text-slate-500">
            Memuat daftar website...
          </div>
        ) : query.isError ? (
          <div
            className="rounded-2xl border border-rose-200 bg-rose-50 px-6 py-6 text-sm text-rose-700"
            role="alert"
          >
            Gagal memuat daftar website: {query.error.message}
          </div>
        ) : (
          <>
            <AssetTable
              items={query.data?.items ?? []}
              isDeleting={deleteMutation.isPending}
              onDelete={handleDelete}
            />
            {query.data && query.data.meta.total_pages > 1 ? (
              <div className="flex items-center justify-between text-sm text-slate-600">
                <span>
                  Halaman {query.data.meta.page} dari{' '}
                  {query.data.meta.total_pages} ({query.data.meta.total}{' '}
                  website)
                </span>
                <div className="flex gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={page <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                  >
                    Sebelumnya
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={page >= query.data.meta.total_pages}
                    onClick={() => setPage((p) => p + 1)}
                  >
                    Berikutnya
                  </Button>
                </div>
              </div>
            ) : null}
          </>
        )}
      </section>
    </AppShell>
  )
}
