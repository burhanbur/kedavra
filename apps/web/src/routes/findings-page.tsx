import { useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { AppShell } from '@/components/layout/app-shell'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import {
  FindingStatusBadge,
  ModeBadge,
  SeverityBadge,
  SourceBadge,
} from '@/features/findings/components/finding-badges'
import { useFindings } from '@/features/findings/hooks/use-findings'
import {
  CATEGORY_OPTIONS,
  DETECTION_MODES,
  FINDING_SEVERITIES,
  FINDING_STATUSES,
  FINDING_STATUS_LABELS,
  MODE_LABELS,
  OWASP_OPTIONS,
  SEVERITY_LABELS,
  getCategoryLabel,
  type DetectionMode,
  type FindingSeverity,
  type FindingStatus,
} from '@/features/findings/schemas/finding.schema'

export function FindingsPage() {
  const navigate = useNavigate()
  const [severity, setSeverity] = useState<FindingSeverity | ''>('')
  const [status, setStatus] = useState<FindingStatus | ''>('')
  const [category, setCategory] = useState('')
  const [owasp, setOwasp] = useState('')
  const [mode, setMode] = useState<DetectionMode | ''>('')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)

  const query = useFindings({
    severity,
    status,
    category,
    detection_mode: mode,
    search,
    page: owasp ? 1 : page,
    per_page: owasp ? 100 : 20,
  })

  const rawItems = query.data?.items ?? []
  const items = owasp
    ? rawItems.filter((f) => f.owasp_category === owasp)
    : rawItems
  const totalPages = query.data?.meta.total_pages ?? 1

  return (
    <AppShell onLogout={() => void navigate({ to: '/login', replace: true })}>
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-950">
            Temuan Keamanan &amp; Anti-Judol
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Saring temuan berdasarkan tingkat bahaya, kategori, OWASP Top
            10:2025, atau metode pemeriksaan.
          </p>
        </div>

        <Card>
          <CardContent className="grid gap-3 py-4 sm:grid-cols-2 lg:grid-cols-6">
            <Input
              aria-label="Cari temuan"
              placeholder="Cari judul atau rule..."
              value={search}
              onChange={(e) => {
                setSearch(e.target.value)
                setPage(1)
              }}
            />
            <select
              aria-label="Filter severity"
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value as FindingSeverity | '')
                setPage(1)
              }}
              className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900"
            >
              <option value="">Semua Severity</option>
              {FINDING_SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {SEVERITY_LABELS[s]}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter status"
              value={status}
              onChange={(e) => {
                setStatus(e.target.value as FindingStatus | '')
                setPage(1)
              }}
              className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900"
            >
              <option value="">Semua Status</option>
              {FINDING_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {FINDING_STATUS_LABELS[s]}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter kategori"
              value={category}
              onChange={(e) => {
                setCategory(e.target.value)
                setPage(1)
              }}
              className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900"
            >
              <option value="">Semua Kategori</option>
              {CATEGORY_OPTIONS.map((c) => (
                <option key={c.value} value={c.value}>
                  {c.label}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter OWASP"
              value={owasp}
              onChange={(e) => {
                setOwasp(e.target.value)
                setPage(1)
              }}
              className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900"
            >
              <option value="">Semua OWASP</option>
              {OWASP_OPTIONS.map((o) => (
                <option key={o} value={o}>
                  {o}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter mode"
              value={mode}
              onChange={(e) => {
                setMode(e.target.value as DetectionMode | '')
                setPage(1)
              }}
              className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900"
            >
              <option value="">Semua Mode</option>
              {DETECTION_MODES.map((m) => (
                <option key={m} value={m}>
                  {MODE_LABELS[m]}
                </option>
              ))}
            </select>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <h2 className="text-base font-semibold text-slate-950">
              Daftar Temuan ({items.length})
            </h2>
          </CardHeader>
          <CardContent>
            {query.isLoading ? (
              <p className="text-sm text-slate-500">Memuat daftar temuan...</p>
            ) : query.isError ? (
              <p className="text-sm text-rose-600" role="alert">
                Gagal memuat daftar temuan.
              </p>
            ) : items.length === 0 ? (
              <p className="py-6 text-center text-sm text-slate-500">
                Tidak ada temuan yang cocok dengan filter saat ini.
              </p>
            ) : (
              <div className="divide-y divide-slate-100">
                {items.map((f) => (
                  <div
                    key={f.id}
                    className="flex flex-col gap-3 py-4 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <SeverityBadge severity={f.severity} />
                        <FindingStatusBadge status={f.status} />
                        <SourceBadge source={f.source} />
                        <ModeBadge mode={f.detection_mode} />
                        {f.owasp_category ? (
                          <span className="rounded-md bg-slate-100 px-2 py-0.5 text-xs text-slate-700">
                            {f.owasp_category}
                          </span>
                        ) : null}
                      </div>
                      <Link
                        to="/findings/$findingId"
                        params={{ findingId: f.id }}
                        className="block text-base font-semibold text-slate-950 hover:text-indigo-600"
                      >
                        {f.title}
                      </Link>
                      <p className="text-xs text-slate-500">
                        {getCategoryLabel(f.category)} · {f.rule_code} ·
                        Terdeteksi {f.occurrence_count}x
                      </p>
                    </div>
                    <Button asChild variant="outline" size="sm">
                      <Link
                        to="/findings/$findingId"
                        params={{ findingId: f.id }}
                      >
                        Lihat Detail
                      </Link>
                    </Button>
                  </div>
                ))}
              </div>
            )}

            {!owasp && totalPages > 1 ? (
              <div className="mt-4 flex items-center justify-between border-t border-slate-100 pt-4 text-sm">
                <span className="text-slate-500">
                  Halaman {page} dari {totalPages}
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
          </CardContent>
        </Card>
      </div>
    </AppShell>
  )
}
