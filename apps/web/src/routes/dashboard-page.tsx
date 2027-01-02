import { useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { AlertTriangle, Globe, ShieldAlert, ShieldCheck } from 'lucide-react'
import { AppShell } from '@/components/layout/app-shell'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import { HealthScoreBadge, VerificationBadge } from '@/features/assets'
import { DashboardTrendsSection } from '@/features/dashboard/components/dashboard-trends-section'
import { useDashboardSummary } from '@/features/dashboard/hooks/use-dashboard'

export function DashboardPage() {
  const navigate = useNavigate()
  const [page, setPage] = useState(1)
  const query = useDashboardSummary(page, 20)

  const summary = query.data?.summary
  const assets = summary?.assets ?? []
  const totalPages = query.data?.meta.total_pages ?? 1

  return (
    <AppShell onLogout={() => void navigate({ to: '/login', replace: true })}>
      <div className="space-y-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-slate-950">
              Dashboard Keamanan Kedavra
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              Pantau skor kesehatan website, temuan Kritis/Tinggi, dan indikator
              judol atau cloaking dalam satu layar.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button asChild variant="outline" size="sm">
              <Link to="/findings">Lihat Semua Temuan</Link>
            </Button>
            <Button asChild size="sm">
              <Link to="/assets/new">Tambah Website</Link>
            </Button>
          </div>
        </div>

        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Card>
            <CardContent className="flex items-center gap-3 py-5">
              <span className="grid size-10 place-items-center rounded-lg bg-indigo-50 text-indigo-600">
                <Globe className="size-5" aria-hidden />
              </span>
              <div>
                <p className="text-xs font-medium text-slate-500">
                  Total Website
                </p>
                <p
                  className="text-2xl font-bold text-slate-950"
                  data-testid="metric-total-assets"
                >
                  {summary?.total_assets ?? 0}
                </p>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="flex items-center gap-3 py-5">
              <span className="grid size-10 place-items-center rounded-lg bg-rose-50 text-rose-600">
                <ShieldAlert className="size-5" aria-hidden />
              </span>
              <div>
                <p className="text-xs font-medium text-slate-500">
                  Temuan Kritis (Terbuka)
                </p>
                <p
                  className="text-2xl font-bold text-rose-700"
                  data-testid="metric-open-critical"
                >
                  {summary?.open_critical_count ?? 0}
                </p>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="flex items-center gap-3 py-5">
              <span className="grid size-10 place-items-center rounded-lg bg-orange-50 text-orange-600">
                <AlertTriangle className="size-5" aria-hidden />
              </span>
              <div>
                <p className="text-xs font-medium text-slate-500">
                  Temuan Tinggi (Terbuka)
                </p>
                <p
                  className="text-2xl font-bold text-orange-700"
                  data-testid="metric-open-high"
                >
                  {summary?.open_high_count ?? 0}
                </p>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="flex items-center gap-3 py-5">
              <span className="grid size-10 place-items-center rounded-lg bg-emerald-50 text-emerald-600">
                <ShieldCheck className="size-5" aria-hidden />
              </span>
              <div>
                <p className="text-xs font-medium text-slate-500">
                  Indikasi Judol / Cloaking
                </p>
                <p
                  className="text-2xl font-bold text-slate-950"
                  data-testid="metric-open-judol"
                >
                  {summary?.open_judol_cloaking_count ?? 0}
                </p>
              </div>
            </CardContent>
          </Card>
        </div>

        <DashboardTrendsSection />

        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-slate-950">
                Skor Kesehatan &amp; Status Website
              </h2>
              <p className="text-sm text-slate-600">
                Skor 0–100 dan agregasi temuan dihitung langsung dari seluruh
                data server.
              </p>
            </div>
            <Link
              to="/assets"
              className="text-sm font-medium text-indigo-600 hover:underline"
            >
              Kelola Website
            </Link>
          </CardHeader>
          <CardContent>
            {query.isLoading ? (
              <p className="text-sm text-slate-500">Memuat data website...</p>
            ) : query.isError ? (
              <p className="text-sm text-rose-600" role="alert">
                Gagal memuat ringkasan dashboard. Silakan coba lagi.
              </p>
            ) : assets.length === 0 ? (
              <div className="py-8 text-center">
                <p className="text-sm text-slate-600">
                  Belum ada website yang terdaftar di Kedavra.
                </p>
                <Button asChild className="mt-3" size="sm">
                  <Link to="/assets/new">Daftarkan Website Pertama</Link>
                </Button>
              </div>
            ) : (
              <>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="border-b border-slate-200 text-xs uppercase text-slate-500">
                      <tr>
                        <th className="px-3 py-2">Website</th>
                        <th className="px-3 py-2">Verifikasi</th>
                        <th className="px-3 py-2">Skor Kesehatan</th>
                        <th className="px-3 py-2">Kritis / Tinggi</th>
                        <th className="px-3 py-2">Judol &amp; Cloaking</th>
                        <th className="px-3 py-2">Aksi</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {assets.map((asset) => {
                        const hasJudol =
                          asset.has_judol_indicator ||
                          asset.has_cloaking_indicator
                        return (
                          <tr key={asset.id} className="hover:bg-slate-50">
                            <td className="px-3 py-3">
                              <p className="font-semibold text-slate-900">
                                {asset.name}
                              </p>
                              <p className="text-xs text-slate-500">
                                {asset.hostname}
                              </p>
                            </td>
                            <td className="px-3 py-3">
                              <VerificationBadge
                                status={asset.verification_status}
                              />
                            </td>
                            <td className="px-3 py-3">
                              <HealthScoreBadge score={asset.health_score} />
                            </td>
                            <td className="px-3 py-3 text-slate-700">
                              <span className="font-semibold text-rose-700">
                                {asset.open_critical_count}
                              </span>{' '}
                              /{' '}
                              <span className="font-semibold text-orange-700">
                                {asset.open_high_count}
                              </span>
                            </td>
                            <td className="px-3 py-3">
                              {asset.last_scan_at === null ? (
                                <span className="rounded-full border border-slate-200 bg-slate-50 px-2.5 py-0.5 text-xs text-slate-600">
                                  Belum di-scan
                                </span>
                              ) : hasJudol ? (
                                <span className="rounded-full border border-rose-200 bg-rose-50 px-2.5 py-0.5 text-xs font-semibold text-rose-700">
                                  Perlu Cek (
                                  {asset.has_cloaking_indicator
                                    ? 'Cloaking'
                                    : ''}
                                  {asset.has_cloaking_indicator &&
                                  asset.has_judol_indicator
                                    ? ' & '
                                    : ''}
                                  {asset.has_judol_indicator ? 'Judol' : ''})
                                </span>
                              ) : (
                                <span className="rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 text-xs font-medium text-emerald-700">
                                  Bersih
                                </span>
                              )}
                            </td>
                            <td className="px-3 py-3">
                              <Button asChild variant="outline" size="sm">
                                <Link
                                  to="/assets/$assetId"
                                  params={{ assetId: asset.id }}
                                >
                                  Detail &amp; Scan
                                </Link>
                              </Button>
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
                {totalPages > 1 ? (
                  <div className="mt-4 flex items-center justify-between border-t border-slate-100 pt-4 text-sm">
                    <span className="text-slate-500">
                      Halaman {page} dari {totalPages} ({summary?.total_assets}{' '}
                      website)
                    </span>
                    <div className="flex gap-2">
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={page <= 1}
                        onClick={() => setPage((p) => Math.max(1, p - 1))}
                      >
                        Sebelumnya
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={page >= totalPages}
                        onClick={() => setPage((p) => p + 1)}
                      >
                        Berikutnya
                      </Button>
                    </div>
                  </div>
                ) : null}
              </>
            )}
          </CardContent>
        </Card>
      </div>
    </AppShell>
  )
}
