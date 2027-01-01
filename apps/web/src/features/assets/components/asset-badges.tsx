import { cn } from '@/lib/utils'
import type {
  CriticalityLevel,
  VerificationStatus,
} from '@/features/assets/schemas/asset.schema'

const verificationStyles: Record<
  VerificationStatus,
  { label: string; className: string }
> = {
  verified: {
    label: 'Terverifikasi',
    className: 'bg-emerald-50 text-emerald-700 ring-emerald-200',
  },
  pending: {
    label: 'Menunggu Cek',
    className: 'bg-amber-50 text-amber-700 ring-amber-200',
  },
  failed: {
    label: 'Verifikasi Gagal',
    className: 'bg-rose-50 text-rose-700 ring-rose-200',
  },
  unverified: {
    label: 'Belum Diverifikasi',
    className: 'bg-slate-100 text-slate-700 ring-slate-200',
  },
}

const criticalityStyles: Record<
  CriticalityLevel,
  { label: string; className: string }
> = {
  critical: {
    label: 'Kritis',
    className: 'bg-rose-50 text-rose-700 ring-rose-200',
  },
  high: {
    label: 'Tinggi',
    className: 'bg-orange-50 text-orange-700 ring-orange-200',
  },
  medium: {
    label: 'Sedang',
    className: 'bg-amber-50 text-amber-700 ring-amber-200',
  },
  low: {
    label: 'Rendah',
    className: 'bg-sky-50 text-sky-700 ring-sky-200',
  },
}

export function VerificationBadge({
  status,
}: Readonly<{ status: VerificationStatus }>) {
  const meta = verificationStyles[status]
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset',
        meta.className,
      )}
    >
      {meta.label}
    </span>
  )
}

export function CriticalityBadge({
  level,
}: Readonly<{ level: CriticalityLevel }>) {
  const meta = criticalityStyles[level]
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset',
        meta.className,
      )}
    >
      {meta.label}
    </span>
  )
}

export function HealthScoreBadge({
  score,
}: Readonly<{ score: number | null }>) {
  if (score === null) {
    return <span className="text-xs text-slate-500">Belum di-scan</span>
  }
  const tone =
    score >= 80
      ? 'bg-emerald-50 text-emerald-700 ring-emerald-200'
      : score >= 50
        ? 'bg-amber-50 text-amber-700 ring-amber-200'
        : 'bg-rose-50 text-rose-700 ring-rose-200'
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold ring-1 ring-inset',
        tone,
      )}
    >
      {score}/100
    </span>
  )
}
