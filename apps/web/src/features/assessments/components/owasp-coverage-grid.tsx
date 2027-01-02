import {
  AlertTriangle,
  CheckCircle2,
  CircleDashed,
  ShieldCheck,
} from 'lucide-react'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  COVERAGE_STATUS_LABELS,
  type CoverageStatus,
  type OwaspCoverageSummary,
} from '@/features/assessments/schemas/assessment.schema'

function badgeClasses(status: CoverageStatus): string {
  switch (status) {
    case 'manual_verified':
      return 'border-emerald-200 bg-emerald-50 text-emerald-700'
    case 'automated':
      return 'border-sky-200 bg-sky-50 text-sky-700'
    case 'needs_fix':
      return 'border-rose-200 bg-rose-50 text-rose-700'
    case 'not_checked':
      return 'border-slate-200 bg-slate-100 text-slate-600'
  }
}

function StatusIcon({ status }: { status: CoverageStatus }) {
  switch (status) {
    case 'manual_verified':
      return <ShieldCheck className="size-4 text-emerald-600" aria-hidden />
    case 'automated':
      return <CheckCircle2 className="size-4 text-sky-600" aria-hidden />
    case 'needs_fix':
      return <AlertTriangle className="size-4 text-rose-600" aria-hidden />
    case 'not_checked':
      return <CircleDashed className="size-4 text-slate-400" aria-hidden />
  }
}

export function OwaspCoverageGrid({
  coverage,
}: {
  coverage: OwaspCoverageSummary
}) {
  return (
    <Card>
      <CardHeader className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-semibold text-slate-950">
            Cakupan OWASP Top 10:2025 ({coverage.categories_covered}/
            {coverage.categories_total})
          </h2>
          <div className="flex flex-wrap gap-2 text-xs text-slate-600">
            <span>Belum dicek: {coverage.not_started_total} item</span>
            <span>·</span>
            <span>Temuan terbuka: {coverage.open_findings_total}</span>
          </div>
        </div>
        <p
          className={`rounded-lg border px-3 py-2 text-xs ${
            coverage.open_findings_total > 0 || coverage.not_started_total > 0
              ? 'border-amber-200 bg-amber-50 text-amber-900'
              : 'border-slate-200 bg-slate-50 text-slate-700'
          }`}
          role="note"
        >
          {coverage.honest_notice}
        </p>
      </CardHeader>
      <CardContent>
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
          {coverage.categories.map((cat) => (
            <div
              key={cat.code}
              className="flex flex-col justify-between rounded-lg border border-slate-200 bg-white p-3"
            >
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-1">
                  <span className="font-mono text-xs font-semibold text-slate-900">
                    {cat.code}
                  </span>
                  <StatusIcon status={cat.coverage_status} />
                </div>
                <p className="text-xs text-slate-600">{cat.label}</p>
              </div>
              <div className="mt-3 space-y-1">
                <span
                  className={`inline-block rounded-md border px-2 py-0.5 text-[11px] font-medium ${badgeClasses(cat.coverage_status)}`}
                >
                  {COVERAGE_STATUS_LABELS[cat.coverage_status]}
                </span>
                <p className="text-[11px] text-slate-500">
                  {cat.passed_items}/{cat.total_items} lulus ·{' '}
                  {cat.open_findings_count} terbuka
                </p>
              </div>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  )
}
