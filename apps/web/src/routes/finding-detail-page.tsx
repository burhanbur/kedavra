import { useState } from 'react'
import { Link, useNavigate, useParams } from '@tanstack/react-router'
import {
  AlertCircle,
  ArrowLeft,
  RefreshCw,
  ShieldAlert,
  Wrench,
} from 'lucide-react'
import { AppShell } from '@/components/layout/app-shell'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  APP_STACK_OPTIONS,
  PROXY_TYPE_OPTIONS,
  getOptionLabel,
} from '@/features/assets'
import { FindingAIPanel } from '@/features/ai/components/finding-ai-panel'
import { FindingCollabPanel } from '@/features/findings/components/finding-collab-panel'
import {
  FindingStatusBadge,
  ModeBadge,
  SeverityBadge,
  SourceBadge,
} from '@/features/findings/components/finding-badges'
import {
  useFinding,
  useRescanFinding,
  useUpdateFindingStatus,
} from '@/features/findings/hooks/use-findings'
import {
  FINDING_STATUSES,
  FINDING_STATUS_LABELS,
  type FindingStatus,
} from '@/features/findings/schemas/finding.schema'
import { normalizeApiError } from '@/lib/api-error'

export function FindingDetailPage() {
  const navigate = useNavigate()
  const { findingId = '' } = useParams({ strict: false })
  const query = useFinding(findingId)
  const updateStatus = useUpdateFindingStatus(findingId)
  const rescan = useRescanFinding(findingId, query.data?.asset_id)

  const [feedback, setFeedback] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  async function handleStatusChange(next: FindingStatus) {
    setFeedback(null)
    setErrorMsg(null)
    try {
      await updateStatus.mutateAsync(next)
      setFeedback(
        `Status temuan diperbarui menjadi "${FINDING_STATUS_LABELS[next]}".`,
      )
    } catch (error) {
      setErrorMsg(normalizeApiError(error).message)
    }
  }

  async function handleRescan() {
    setFeedback(null)
    setErrorMsg(null)
    try {
      await rescan.mutateAsync()
      setFeedback('Re-scan verifikasi berhasil dimasukkan ke antrean.')
    } catch (error) {
      setErrorMsg(normalizeApiError(error).message)
    }
  }

  const finding = query.data
  const pb = finding?.playbook

  return (
    <AppShell onLogout={() => void navigate({ to: '/login', replace: true })}>
      <div className="space-y-6">
        <Link
          to="/findings"
          className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-600 hover:text-indigo-600"
        >
          <ArrowLeft className="size-4" aria-hidden />
          Kembali ke Daftar Temuan
        </Link>

        {query.isLoading ? (
          <Card>
            <CardContent className="py-10 text-center text-sm text-slate-500">
              Memuat detail temuan...
            </CardContent>
          </Card>
        ) : query.isError || !finding ? (
          <Card>
            <CardContent
              className="py-10 text-center text-sm text-rose-600"
              role="alert"
            >
              Temuan tidak ditemukan atau gagal dimuat.
            </CardContent>
          </Card>
        ) : (
          <>
            <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={finding.severity} />
                  <FindingStatusBadge status={finding.status} />
                  <SourceBadge source={finding.source} />
                  <ModeBadge mode={finding.detection_mode} />
                  {finding.owasp_category ? (
                    <span className="rounded-md bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-700">
                      {finding.owasp_category}
                    </span>
                  ) : null}
                  {finding.cwe_id ? (
                    <span className="rounded-md bg-slate-100 px-2 py-0.5 text-xs text-slate-600">
                      {finding.cwe_id}
                    </span>
                  ) : null}
                </div>
                <h1 className="text-2xl font-bold tracking-tight text-slate-950">
                  {pb?.title ?? finding.title}
                </h1>
                <p className="text-sm text-slate-600">
                  Rule: <span className="font-mono">{finding.rule_code}</span>
                  {finding.asset ? (
                    <>
                      {' '}
                      · Website:{' '}
                      <Link
                        to="/assets/$assetId"
                        params={{ assetId: finding.asset.id }}
                        className="font-medium text-indigo-600 hover:underline"
                      >
                        {finding.asset.name}
                      </Link>
                    </>
                  ) : null}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="Ubah status temuan"
                  value={finding.status}
                  onChange={(e) =>
                    void handleStatusChange(e.target.value as FindingStatus)
                  }
                  disabled={updateStatus.isPending}
                  className="h-9 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900"
                >
                  {FINDING_STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {FINDING_STATUS_LABELS[s]}
                    </option>
                  ))}
                </select>
                <Button
                  type="button"
                  size="sm"
                  onClick={() => void handleRescan()}
                  disabled={rescan.isPending}
                >
                  <RefreshCw className="mr-1.5 size-4" aria-hidden />
                  Re-scan Verifikasi
                </Button>
              </div>
            </div>

            {feedback ? (
              <p className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm text-emerald-800">
                {feedback}
              </p>
            ) : null}
            {errorMsg ? (
              <p
                className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700"
                role="alert"
              >
                {errorMsg}
              </p>
            ) : null}

            <div className="grid gap-4 lg:grid-cols-3">
              <Card>
                <CardHeader className="flex flex-row items-center gap-2">
                  <AlertCircle className="size-5 text-sky-600" aria-hidden />
                  <h2 className="text-base font-semibold text-slate-950">
                    Apa yang salah?
                  </h2>
                </CardHeader>
                <CardContent className="text-sm text-slate-700">
                  {pb?.summary_plain ?? finding.summary_plain}
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="flex flex-row items-center gap-2">
                  <ShieldAlert className="size-5 text-rose-600" aria-hidden />
                  <h2 className="text-base font-semibold text-slate-950">
                    Kenapa bahaya?
                  </h2>
                </CardHeader>
                <CardContent className="text-sm text-slate-700">
                  {pb?.impact_plain ?? finding.impact_plain}
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="flex flex-row items-center gap-2">
                  <Wrench className="size-5 text-emerald-600" aria-hidden />
                  <h2 className="text-base font-semibold text-slate-950">
                    Cara benerinnya?
                  </h2>
                </CardHeader>
                <CardContent className="space-y-3 text-sm text-slate-700">
                  <p>{pb?.remediation_steps ?? finding.remediation_steps}</p>
                  {pb ? (
                    <>
                      <div className="rounded-lg border border-indigo-100 bg-indigo-50 p-3">
                        <p className="text-xs font-semibold text-indigo-900">
                          Panduan{' '}
                          {getOptionLabel(APP_STACK_OPTIONS, pb.app_stack)}
                        </p>
                        <p className="mt-1 text-xs text-indigo-800">
                          {pb.stack_guidance}
                        </p>
                      </div>
                      <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                        <p className="text-xs font-semibold text-slate-900">
                          Panduan Proxy (
                          {getOptionLabel(PROXY_TYPE_OPTIONS, pb.proxy_type)})
                        </p>
                        <p className="mt-1 text-xs text-slate-700">
                          {pb.proxy_guidance}
                        </p>
                      </div>
                    </>
                  ) : null}
                </CardContent>
              </Card>
            </div>

            <Card>
              <CardHeader>
                <h2 className="text-base font-semibold text-slate-950">
                  Bukti Teredaksi ({finding.occurrences?.length ?? 0})
                </h2>
                <p className="text-xs text-slate-500">
                  Data sensitif telah diredaksi di server dan ditampilkan murni
                  sebagai teks aman.
                </p>
              </CardHeader>
              <CardContent className="space-y-3">
                {finding.affected_url ? (
                  <p className="text-sm text-slate-700">
                    <span className="font-medium">Origin/URL terdampak:</span>{' '}
                    <span className="font-mono text-xs">
                      {finding.affected_url}
                    </span>
                  </p>
                ) : null}
                {!finding.occurrences || finding.occurrences.length === 0 ? (
                  <p className="text-sm text-slate-500">
                    Belum ada riwayat bukti tambahan.
                  </p>
                ) : (
                  finding.occurrences.map((occ) => (
                    <div
                      key={occ.id}
                      className="rounded-lg border border-slate-200 bg-slate-50 p-3"
                    >
                      <p className="mb-2 text-xs text-slate-500">
                        Check: {occ.check_key} ·{' '}
                        {new Date(occ.detected_at).toLocaleString('id-ID')}
                      </p>
                      <pre className="overflow-x-auto whitespace-pre-wrap break-words font-mono text-xs text-slate-800">
                        {JSON.stringify(occ.evidence_redacted, null, 2)}
                      </pre>
                    </div>
                  ))
                )}
              </CardContent>
            </Card>

            <FindingAIPanel findingId={finding.id} category={finding.category} />

            <FindingCollabPanel findingId={finding.id} />
          </>
        )}
      </div>
    </AppShell>
  )
}
