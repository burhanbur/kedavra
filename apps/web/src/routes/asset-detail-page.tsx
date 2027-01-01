import { Link, useNavigate, useParams } from '@tanstack/react-router'
import { ArrowLeft, Pencil, ShieldAlert, Trash2 } from 'lucide-react'
import { AppShell } from '@/components/layout/app-shell'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  APP_STACK_OPTIONS,
  CRITICALITY_OPTIONS,
  CriticalityBadge,
  ENVIRONMENT_OPTIONS,
  HealthScoreBadge,
  PROXY_TYPE_OPTIONS,
  VerificationBadge,
  getOptionLabel,
  useAsset,
  useDeleteAsset,
} from '@/features/assets'

export function AssetDetailPage() {
  const navigate = useNavigate()
  const { assetId = '' } = useParams({ strict: false })
  const query = useAsset(assetId)
  const deleteMutation = useDeleteAsset()

  async function handleDelete() {
    const asset = query.data
    if (!asset) return
    if (!window.confirm(`Hapus website "${asset.name}" (${asset.hostname})?`)) {
      return
    }
    await deleteMutation.mutateAsync(asset.id)
    await navigate({ to: '/assets' })
  }

  return (
    <AppShell onLogout={() => void navigate({ to: '/login', replace: true })}>
      <div className="space-y-6">
        <Link
          className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-600 hover:text-indigo-600"
          to="/assets"
        >
          <ArrowLeft className="size-4" aria-hidden />
          Kembali ke Daftar Website
        </Link>

        {query.isLoading ? (
          <Card>
            <CardContent className="py-10 text-center text-sm text-slate-500">
              Memuat detail website...
            </CardContent>
          </Card>
        ) : query.isError || !query.data ? (
          <Card>
            <CardContent
              className="py-10 text-center text-sm text-rose-600"
              role="alert"
            >
              Website tidak ditemukan atau gagal dimuat.
            </CardContent>
          </Card>
        ) : (
          <>
            <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h1 className="text-2xl font-bold tracking-tight text-slate-950">
                    {query.data.name}
                  </h1>
                  <VerificationBadge status={query.data.verification_status} />
                </div>
                <p className="mt-1 text-sm text-slate-600">
                  {query.data.base_url}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <Button asChild variant="outline" size="sm">
                  <Link
                    to="/assets/$assetId/edit"
                    params={{ assetId: query.data.id }}
                  >
                    <Pencil className="size-4" aria-hidden />
                    Edit
                  </Link>
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={deleteMutation.isPending}
                  onClick={() => void handleDelete()}
                >
                  <Trash2 className="size-4 text-rose-600" aria-hidden />
                  Hapus
                </Button>
              </div>
            </div>

            {query.data.verification_status !== 'verified' ? (
              <div className="flex items-start gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-800">
                <ShieldAlert className="mt-0.5 size-5 shrink-0" aria-hidden />
                <p>
                  Domain ini belum diverifikasi. Wizard verifikasi kepemilikan
                  domain (DNS TXT, file <code>.well-known</code>, atau meta tag)
                  akan tersedia pada tahap berikutnya sebelum scan dapat
                  dijalankan.
                </p>
              </div>
            ) : null}

            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <Card>
                <CardHeader className="pb-2">
                  <p className="text-xs font-medium text-slate-500 uppercase">
                    Skor Kesehatan
                  </p>
                </CardHeader>
                <CardContent>
                  <HealthScoreBadge score={query.data.health_score} />
                </CardContent>
              </Card>
              <Card>
                <CardHeader className="pb-2">
                  <p className="text-xs font-medium text-slate-500 uppercase">
                    Environment & Kepentingan
                  </p>
                </CardHeader>
                <CardContent className="flex items-center gap-2">
                  <span className="text-sm font-medium text-slate-900">
                    {getOptionLabel(
                      ENVIRONMENT_OPTIONS,
                      query.data.environment,
                    )}
                  </span>
                  <CriticalityBadge level={query.data.criticality} />
                </CardContent>
              </Card>
              <Card>
                <CardHeader className="pb-2">
                  <p className="text-xs font-medium text-slate-500 uppercase">
                    Stack & Proxy / Gateway
                  </p>
                </CardHeader>
                <CardContent>
                  <p className="text-sm font-medium text-slate-900">
                    {getOptionLabel(APP_STACK_OPTIONS, query.data.app_stack)}
                  </p>
                  <p className="text-xs text-slate-500">
                    {getOptionLabel(PROXY_TYPE_OPTIONS, query.data.proxy_type)}
                  </p>
                </CardContent>
              </Card>
            </div>

            <Card>
              <CardHeader>
                <h2 className="text-base font-semibold text-slate-950">
                  Informasi Tambahan
                </h2>
              </CardHeader>
              <CardContent className="space-y-4 text-sm">
                <div>
                  <p className="font-medium text-slate-700">Hostname</p>
                  <p className="text-slate-600">{query.data.hostname}</p>
                </div>
                <div>
                  <p className="font-medium text-slate-700">Tag</p>
                  {query.data.tags.length === 0 ? (
                    <p className="text-slate-500">Tidak ada tag.</p>
                  ) : (
                    <div className="mt-1 flex flex-wrap gap-1.5">
                      {query.data.tags.map((tag) => (
                        <span
                          key={tag}
                          className="rounded-md bg-slate-100 px-2 py-0.5 text-xs text-slate-700"
                        >
                          {tag}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
                <div>
                  <p className="font-medium text-slate-700">Catatan</p>
                  <p className="text-slate-600">
                    {query.data.notes ?? 'Belum ada catatan.'}
                  </p>
                </div>
                <div>
                  <p className="font-medium text-slate-700">Kepentingan</p>
                  <p className="text-slate-600">
                    {getOptionLabel(
                      CRITICALITY_OPTIONS,
                      query.data.criticality,
                    )}
                  </p>
                </div>
              </CardContent>
            </Card>
          </>
        )}
      </div>
    </AppShell>
  )
}
