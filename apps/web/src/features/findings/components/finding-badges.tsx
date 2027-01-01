import { cn } from '@/lib/utils'
import {
  FINDING_STATUS_LABELS,
  MODE_LABELS,
  SEVERITY_LABELS,
  SOURCE_LABELS,
  type DetectionMode,
  type FindingSeverity,
  type FindingSource,
  type FindingStatus,
} from '@/features/findings/schemas/finding.schema'

const SEVERITY_STYLES: Record<FindingSeverity, string> = {
  critical: 'bg-rose-100 text-rose-800 border-rose-200',
  high: 'bg-orange-100 text-orange-800 border-orange-200',
  medium: 'bg-amber-100 text-amber-800 border-amber-200',
  low: 'bg-sky-100 text-sky-800 border-sky-200',
  info: 'bg-slate-100 text-slate-700 border-slate-200',
}

const STATUS_STYLES: Record<FindingStatus, string> = {
  open: 'bg-rose-50 text-rose-700 border-rose-200',
  in_progress: 'bg-amber-50 text-amber-700 border-amber-200',
  resolved: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  accepted_risk: 'bg-slate-100 text-slate-700 border-slate-200',
  false_positive: 'bg-indigo-50 text-indigo-700 border-indigo-200',
}

export function SeverityBadge({
  severity,
}: {
  readonly severity: FindingSeverity
}) {
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold',
        SEVERITY_STYLES[severity],
      )}
    >
      {SEVERITY_LABELS[severity]}
    </span>
  )
}

export function FindingStatusBadge({
  status,
}: {
  readonly status: FindingStatus
}) {
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium',
        STATUS_STYLES[status],
      )}
    >
      {FINDING_STATUS_LABELS[status]}
    </span>
  )
}

export function SourceBadge({ source }: { readonly source: FindingSource }) {
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium',
        source === 'automated'
          ? 'border-indigo-200 bg-indigo-50 text-indigo-700'
          : 'border-violet-200 bg-violet-50 text-violet-700',
      )}
    >
      {SOURCE_LABELS[source]}
    </span>
  )
}

export function ModeBadge({ mode }: { readonly mode: DetectionMode }) {
  return (
    <span className="inline-flex items-center rounded-md border border-slate-200 bg-white px-2 py-0.5 text-xs font-medium text-slate-700">
      {MODE_LABELS[mode]}
    </span>
  )
}
