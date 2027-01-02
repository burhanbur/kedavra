import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { Bell, Lock, TrendingUp } from 'lucide-react'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import { HealthScoreBadge } from '@/features/assets'
import {
  APP_STACK_OPTIONS,
  ENVIRONMENT_OPTIONS,
} from '@/features/assets/schemas/asset.schema'
import { useDashboardTrends } from '@/features/dashboard/hooks/use-dashboard'
import {
  TREND_DAY_OPTIONS,
  type DashboardHealthPoint,
} from '@/features/dashboard/schemas/dashboard.schema'

const SEVERITY_META: Record<string, { label: string; bar: string }> = {
  critical: { label: 'Kritis', bar: 'bg-rose-600' },
  high: { label: 'Tinggi', bar: 'bg-orange-500' },
  medium: { label: 'Sedang', bar: 'bg-amber-400' },
  low: { label: 'Rendah', bar: 'bg-sky-500' },
  info: { label: 'Info', bar: 'bg-slate-400' },
}

const ALERT_STATUS_META: Record<string, { label: string; className: string }> =
  {
    sent: {
      label: 'Terkirim',
      className: 'border-emerald-200 bg-emerald-50 text-emerald-700',
    },
    failed: {
      label: 'Gagal',
      className: 'border-rose-200 bg-rose-50 text-rose-700',
    },
    pending: {
      label: 'Menunggu',
      className: 'border-amber-200 bg-amber-50 text-amber-700',
    },
  }

function HealthTrendChart({ points }: { points: DashboardHealthPoint[] }) {
  if (points.length === 0) {
    return (
      <p className="py-8 text-center text-sm text-slate-500">
        Belum ada scan selesai pada rentang waktu dan filter ini.
      </p>
    )
  }

  const width = 560
  const height = 190
  const padX = 36
  const padY = 20
  const innerW = width - padX * 2
  const innerH = height - padY * 2

  const coords = points.map((pt, idx) => {
    const x =
      points.length === 1
        ? padX + innerW / 2
        : padX + (idx / (points.length - 1)) * innerW
    const y = padY + (1 - Math.max(0, Math.min(100, pt.avg_health_score)) / 100) * innerH
    return { x, y, pt }
  })

  const polyline = coords.map((c) => `${c.x},${c.y}`).join(' ')
  const first = coords[0]
  const last = coords[coords.length - 1]
  if (!first || !last) return null

  const area = [
    `${first.x},${padY + innerH}`,
    ...coords.map((c) => `${c.x},${c.y}`),
    `${last.x},${padY + innerH}`,
  ].join(' ')

  return (
    <div className="space-y-2">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="h-48 w-full"
        role="img"
        aria-label="Grafik tren rata-rata skor kesehatan website"
      >
        <title>Tren rata-rata skor kesehatan (0 hingga 100)</title>
        {[0, 50, 100].map((val) => {
          const y = padY + (1 - val / 100) * innerH
          return (
            <g key={val}>
              <line
                x1={padX}
                x2={width - padX}
                y1={y}
                y2={y}
                stroke="#e2e8f0"
                strokeDasharray="4 4"
              />
              <text
                x={padX - 6}
                y={y + 4}
                textAnchor="end"
                fontSize="10"
                fill="#64748b"
              >
                {val}
              </text>
            </g>
          )
        })}
        {coords.length > 1 ? (
          <>
            <polygon points={area} fill="#e0e7ff" opacity="0.65" />
            <polyline
              fill="none"
              stroke="#4f46e5"
              strokeWidth="2.5"
              points={polyline}
            />
          </>
        ) : null}
        {coords.map(({ x, y, pt }) => (
          <circle key={pt.date} cx={x} cy={y} r="4.5" fill="#4f46e5">
            <title>
              {`${pt.date}: Skor ${pt.avg_health_score} (${pt.completed_scans} scan, Kritis ${pt.critical_count}, Tinggi ${pt.high_count})`}
            </title>
          </circle>
        ))}
        <text x={first.x} y={height - 2} textAnchor="middle" fontSize="10" fill="#64748b">
          {first.pt.date}
        </text>
        {coords.length > 1 ? (
          <text
            x={last.x}
            y={height - 2}
            textAnchor="middle"
            fontSize="10"
            fill="#64748b"
          >
            {last.pt.date}
          </text>
        ) : null}
      </svg>
      <p className="text-xs text-slate-500">
        {points.length} hari terdata · Skor terakhir:{' '}
        <span className="font-semibold text-slate-800">
          {last.pt.avg_health_score}/100
        </span>
      </p>
    </div>
  )
}

export function DashboardTrendsSection() {
  const [days, setDays] = useState<number>(30)
  const [environment, setEnvironment] = useState<string>('')
  const [appStack, setAppStack] = useState<string>('')

  const trendParams = {
    days,
    ...(environment ? { environment } : {}),
    ...(appStack ? { app_stack: appStack } : {}),
  }
  const query = useDashboardTrends(trendParams)
  const data = query.data
  const maxSeverity = Math.max(
    1,
    ...(data?.findings_by_severity.map((i) => i.count) ?? [0]),
  )
  const maxCategory = Math.max(
    1,
    ...(data?.findings_by_category.map((i) => i.count) ?? [0]),
  )

  return (
    <section className="space-y-4" aria-label="Tren Keamanan dan Riwayat Alert">
      <div className="flex flex-col gap-3 rounded-xl border border-slate-200 bg-white p-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="flex items-center gap-2">
          <span className="grid size-8 place-items-center rounded-lg bg-indigo-50 text-indigo-600">
            <TrendingUp className="size-4" aria-hidden />
          </span>
          <div>
            <h2 className="text-sm font-semibold text-slate-950">
              Tren Keamanan &amp; Alerting History
            </h2>
            <p className="text-xs text-slate-500">
              Filter lintas rentang waktu, environment, dan teknologi aplikasi.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <label className="text-xs text-slate-600">
            <span className="mb-1 block font-medium">Rentang Waktu</span>
            <select
              aria-label="Filter Rentang Waktu"
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
            >
              {TREND_DAY_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>
          <label className="text-xs text-slate-600">
            <span className="mb-1 block font-medium">Environment</span>
            <select
              aria-label="Filter Environment"
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
              value={environment}
              onChange={(e) => setEnvironment(e.target.value)}
            >
              <option value="">Semua Environment</option>
              {ENVIRONMENT_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>
          <label className="text-xs text-slate-600">
            <span className="mb-1 block font-medium">Stack Aplikasi</span>
            <select
              aria-label="Filter Stack Aplikasi"
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
              value={appStack}
              onChange={(e) => setAppStack(e.target.value)}
            >
              <option value="">Semua Stack</option>
              {APP_STACK_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>
        </div>
      </div>

      {query.isLoading ? (
        <Card>
          <CardContent className="py-8 text-center text-sm text-slate-500">
            Memuat tren keamanan...
          </CardContent>
        </Card>
      ) : query.isError ? (
        <Card>
          <CardContent className="py-6 text-center text-sm text-rose-600" role="alert">
            Gagal memuat data tren keamanan. Silakan coba lagi.
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <h3 className="text-sm font-semibold text-slate-950">
                Tren Skor Kesehatan ({days} Hari)
              </h3>
              <p className="text-xs text-slate-500">
                Rata-rata skor harian dari seluruh scan yang selesai (0–100).
              </p>
            </CardHeader>
            <CardContent>
              <HealthTrendChart points={data?.health_trend ?? []} />
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <h3 className="text-sm font-semibold text-slate-950">
                Temuan Terbuka per Severity &amp; Kategori
              </h3>
              <p className="text-xs text-slate-500">
                Temuan berstatus terbuka yang terlihat dalam {days} hari terakhir.
              </p>
            </CardHeader>
            <CardContent className="space-y-4">
              <div>
                <p className="mb-2 text-xs font-semibold uppercase text-slate-500">
                  Berdasarkan Severity
                </p>
                {(data?.findings_by_severity.length ?? 0) === 0 ? (
                  <p className="text-xs text-slate-500">
                    Tidak ada temuan terbuka pada filter ini.
                  </p>
                ) : (
                  <ul className="space-y-2">
                    {data?.findings_by_severity.map((item) => {
                      const meta = SEVERITY_META[item.key] ?? {
                        label: item.key,
                        bar: 'bg-slate-400',
                      }
                      const pct = Math.max(4, Math.round((item.count / maxSeverity) * 100))
                      return (
                        <li key={item.key} className="space-y-1">
                          <div className="flex justify-between text-xs">
                            <span className="font-medium text-slate-700">
                              {meta.label}
                            </span>
                            <span className="font-semibold text-slate-900">
                              {item.count}
                            </span>
                          </div>
                          <div className="h-2 w-full rounded-full bg-slate-100">
                            <div
                              className={`h-2 rounded-full ${meta.bar}`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                        </li>
                      )
                    })}
                  </ul>
                )}
              </div>
              <div className="border-t border-slate-100 pt-3">
                <p className="mb-2 text-xs font-semibold uppercase text-slate-500">
                  Berdasarkan Kategori
                </p>
                {(data?.findings_by_category.length ?? 0) === 0 ? (
                  <p className="text-xs text-slate-500">
                    Belum ada kategori temuan terbuka.
                  </p>
                ) : (
                  <ul className="space-y-1.5">
                    {data?.findings_by_category.slice(0, 6).map((item) => {
                      const pct = Math.max(4, Math.round((item.count / maxCategory) * 100))
                      return (
                        <li key={item.key} className="flex items-center gap-2 text-xs">
                          <span className="w-28 truncate font-medium text-slate-700">
                            {item.key}
                          </span>
                          <div className="h-2 flex-1 rounded-full bg-slate-100">
                            <div
                              className="h-2 rounded-full bg-indigo-500"
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                          <span className="w-8 text-right font-semibold text-slate-900">
                            {item.count}
                          </span>
                        </li>
                      )
                    })}
                  </ul>
                )}
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <h3 className="text-sm font-semibold text-slate-950">
                Aplikasi Paling Berisiko
              </h3>
              <p className="text-xs text-slate-500">
                Diurutkan berdasarkan temuan Kritis/Tinggi terbanyak dan skor terendah.
              </p>
            </CardHeader>
            <CardContent>
              {(data?.riskiest_assets.length ?? 0) === 0 ? (
                <p className="py-4 text-sm text-slate-500">
                  Tidak ada website yang cocok dengan filter ini.
                </p>
              ) : (
                <ul className="divide-y divide-slate-100">
                  {data?.riskiest_assets.map((asset) => (
                    <li
                      key={asset.id}
                      className="flex items-center justify-between gap-3 py-2.5 text-sm"
                    >
                      <div className="min-w-0">
                        <Link
                          to="/assets/$assetId"
                          params={{ assetId: asset.id }}
                          className="truncate font-semibold text-indigo-700 hover:underline"
                        >
                          {asset.name}
                        </Link>
                        <p className="truncate text-xs text-slate-500">
                          {asset.environment} · {asset.app_stack} ·{' '}
                          <span className="text-rose-700">
                            {asset.open_critical_count} kritis
                          </span>
                          ,{' '}
                          <span className="text-orange-700">
                            {asset.open_high_count} tinggi
                          </span>
                        </p>
                      </div>
                      <HealthScoreBadge score={asset.health_score} />
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <h3 className="flex items-center gap-1.5 text-sm font-semibold text-slate-950">
                  <Bell className="size-4 text-indigo-600" aria-hidden />
                  Riwayat Alert Terbaru
                </h3>
                <p className="text-xs text-slate-500">
                  Status pengiriman notifikasi scan dalam {days} hari terakhir.
                </p>
              </div>
              {data?.alerts_accessible ? (
                <Link
                  to="/notifications"
                  className="text-xs font-medium text-indigo-600 hover:underline"
                >
                  Kelola Notifikasi
                </Link>
              ) : null}
            </CardHeader>
            <CardContent>
              {!data?.alerts_accessible ? (
                <div className="flex items-start gap-2 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-600">
                  <Lock className="mt-0.5 size-4 shrink-0 text-slate-500" aria-hidden />
                  <p>
                    Riwayat alert hanya tampil untuk akun yang memiliki izin{' '}
                    <code className="font-mono">notifications.read</code>.
                  </p>
                </div>
              ) : data.recent_alerts.length === 0 ? (
                <p className="py-4 text-sm text-slate-500">
                  Belum ada pengiriman alert pada rentang waktu dan filter ini.
                </p>
              ) : (
                <ul className="divide-y divide-slate-100">
                  {data.recent_alerts.map((alert) => {
                    const st = ALERT_STATUS_META[alert.status] ?? {
                      label: alert.status,
                      className: 'border-slate-200 bg-slate-50 text-slate-700',
                    }
                    return (
                      <li key={alert.id} className="space-y-1 py-2.5 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate font-semibold text-slate-900">
                            {alert.asset_name} · {alert.channel_name}
                          </span>
                          <span
                            className={`shrink-0 rounded-full border px-2 py-0.5 font-medium ${st.className}`}
                          >
                            {st.label}
                          </span>
                        </div>
                        <p className="text-slate-500">
                          {alert.channel_type} · {alert.attempt_count} percobaan ·{' '}
                          {new Date(alert.created_at).toLocaleString('id-ID')}
                        </p>
                        {alert.last_error ? (
                          <p className="text-rose-600">{alert.last_error}</p>
                        ) : null}
                      </li>
                    )
                  })}
                </ul>
              )}
            </CardContent>
          </Card>
        </div>
      )}
    </section>
  )
}
