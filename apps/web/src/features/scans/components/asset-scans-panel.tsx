import { useEffect, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Loader2,
  Play,
  Square,
  XCircle,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  CHECK_STATUS_LABELS,
  SCAN_STATUS_LABELS,
  getCheckLabel,
  type CheckStatus,
  type ScanProfile,
  type ScanStatus,
} from '@/features/scans/schemas/scan.schema'
import { useGreyboxProfiles } from '@/features/greybox/hooks/use-greybox'
import {
  useAssetScans,
  useCancelScan,
  useScanRun,
  useTriggerScan,
} from '@/features/scans/hooks/use-scans'
import { normalizeApiError } from '@/lib/api-error'
import { cn } from '@/lib/utils'

const SCAN_BADGE_CLASSES: Record<ScanStatus, string> = {
  queued: 'bg-sky-50 text-sky-700 border-sky-200',
  running: 'bg-indigo-50 text-indigo-700 border-indigo-200',
  completed: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  failed: 'bg-rose-50 text-rose-700 border-rose-200',
  cancelled: 'bg-slate-100 text-slate-600 border-slate-200',
}

const CHECK_BADGE_CLASSES: Record<CheckStatus, string> = {
  passed: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  warning: 'bg-amber-50 text-amber-800 border-amber-200',
  failed: 'bg-rose-50 text-rose-700 border-rose-200',
  skipped: 'bg-slate-100 text-slate-600 border-slate-200',
  error: 'bg-orange-50 text-orange-800 border-orange-200',
}

function CheckIcon({ status }: { readonly status: CheckStatus }) {
  switch (status) {
    case 'passed':
      return <CheckCircle2 className="size-4 text-emerald-600" aria-hidden />
    case 'warning':
      return <AlertTriangle className="size-4 text-amber-600" aria-hidden />
    case 'failed':
      return <XCircle className="size-4 text-rose-600" aria-hidden />
    case 'error':
      return <AlertTriangle className="size-4 text-orange-600" aria-hidden />
    default:
      return <Clock className="size-4 text-slate-400" aria-hidden />
  }
}

export function AssetScansPanel({ assetId }: { readonly assetId: string }) {
  const [profile, setProfile] = useState<ScanProfile>('safe')
  const [mode, setMode] = useState<'black_box' | 'grey_box'>('black_box')
  const [authProfileId, setAuthProfileId] = useState<string>('')
  const [selectedRunId, setSelectedRunId] = useState<string>('')
  const [actionError, setActionError] = useState<string | null>(null)

  const queryClient = useQueryClient()
  const listQuery = useAssetScans(assetId)
  const greyboxQuery = useGreyboxProfiles(assetId)
  const usableProfiles = (greyboxQuery.data ?? []).filter((p) => p.is_active && !p.is_expired)
  const triggerMutation = useTriggerScan(assetId)
  const cancelMutation = useCancelScan(assetId)

  const runs = listQuery.data?.items ?? []
  const activeRunId =
    selectedRunId ||
    runs.find((r) => r.status === 'queued' || r.status === 'running')?.id ||
    runs[0]?.id ||
    ''
  const detailQuery = useScanRun(activeRunId)
  const detailRun = detailQuery.data
  useEffect(() => {
    if (detailRun?.status === 'completed') {
      void queryClient.invalidateQueries({ queryKey: ['findings'] })
      void queryClient.invalidateQueries({ queryKey: ['assets'] })
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] })
      void queryClient.invalidateQueries({ queryKey: ['scans', 'asset', assetId] })
    }
  }, [assetId, detailRun?.id, detailRun?.status, queryClient])

  const hasActiveRun = runs.some(
    (r) => r.status === 'queued' || r.status === 'running',
  )

  async function handleStartScan() {
    setActionError(null)
    if (mode === 'grey_box' && !authProfileId) {
      setActionError('Pilih profil auth test non-admin yang aktif sebelum menjalankan scan grey-box.')
      return
    }
    try {
      const created = await triggerMutation.mutateAsync({
        profile,
        mode,
        auth_profile_id: mode === 'grey_box' ? authProfileId : undefined,
      })
      setSelectedRunId(created.id)
    } catch (error) {
      setActionError(normalizeApiError(error).message)
    }
  }

  async function handleCancel(scanId: string) {
    setActionError(null)
    try {
      await cancelMutation.mutateAsync(scanId)
    } catch (error) {
      setActionError(normalizeApiError(error).message)
    }
  }

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <h2 className="text-base font-semibold text-slate-950">
            Mulai Pemeriksaan Keamanan
          </h2>
          <p className="text-sm text-slate-600">
            Pilih profil pemeriksaan non-invasif untuk menguji konfigurasi,
            OWASP Top 10:2025, serta indikasi judol dan cloaking.
          </p>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-end">
            <div className="space-y-1">
              <label
                htmlFor="scan-mode-select"
                className="block text-sm font-medium text-slate-700"
              >
                Mode Uji
              </label>
              <select
                id="scan-mode-select"
                value={mode}
                onChange={(e) => setMode(e.target.value as 'black_box' | 'grey_box')}
                className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none"
              >
                <option value="black_box">Black-Box (tanpa login)</option>
                <option value="grey_box">Grey-Box (akun test sementara)</option>
              </select>
            </div>
            {mode === 'grey_box' ? (
              <div className="space-y-1">
                <label
                  htmlFor="scan-auth-profile-select"
                  className="block text-sm font-medium text-slate-700"
                >
                  Profil Auth Test
                </label>
                <select
                  id="scan-auth-profile-select"
                  value={authProfileId}
                  onChange={(e) => setAuthProfileId(e.target.value)}
                  className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none"
                >
                  <option value="">-- Pilih profil aktif --</option>
                  {usableProfiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.role_label})
                    </option>
                  ))}
                </select>
              </div>
            ) : null}
            <div className="space-y-1">
              <label
                htmlFor="scan-profile-select"
                className="block text-sm font-medium text-slate-700"
              >
                Profil Scan
              </label>
              <select
                id="scan-profile-select"
                value={profile}
                onChange={(e) => setProfile(e.target.value as ScanProfile)}
                className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none"
              >
                <option value="passive">
                  Passive (super ringan, 1 halaman saja)
                </option>
                <option value="safe">
                  Safe (direkomendasikan: OWASP + Anti-Judol + Cloaking)
                </option>
                {mode === 'black_box' ? (
                  <>
                    <option value="standard" disabled>
                      Standard (belum aktif — menunggu isolasi runtime Nuclei)
                    </option>
                    <option value="active" disabled>
                      Active (belum aktif — menunggu isolasi runtime Nuclei)
                    </option>
                  </>
                ) : null}
              </select>
            </div>
            <Button
              type="button"
              onClick={() => void handleStartScan()}
              disabled={triggerMutation.isPending || hasActiveRun}
            >
              {triggerMutation.isPending ? (
                <Loader2 className="mr-2 size-4 animate-spin" aria-hidden />
              ) : (
                <Play className="mr-2 size-4" aria-hidden />
              )}
              {hasActiveRun ? 'Scan Sedang Berjalan' : 'Mulai Scan'}
            </Button>
          </div>
          {mode === 'grey_box' ? (
            <p className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900" role="note">
              Peringatan: Gunakan HANYA akun test non-admin sementara. Profil kedaluwarsa otomatis ditolak oleh server.
            </p>
          ) : (
            <p className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-600" role="note">
              Profil Standard/Active (Nuclei) sengaja dinonaktifkan sampai isolasi jaringan egress fail-closed tersedia di runtime. Gunakan Passive atau Safe.
            </p>
          )}
          {actionError ? (
            <p
              className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700"
              role="alert"
            >
              {actionError}
            </p>
          ) : null}
        </CardContent>
      </Card>

      {detailRun ? (
        <Card>
          <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-base font-semibold text-slate-950">
                  Progres Scan
                </h3>
                <span
                  className={cn(
                    'inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold',
                    SCAN_BADGE_CLASSES[detailRun.status],
                  )}
                >
                  {detailRun.status === 'queued' ||
                  detailRun.status === 'running' ? (
                    <Loader2 className="size-3 animate-spin" aria-hidden />
                  ) : null}
                  {SCAN_STATUS_LABELS[detailRun.status]}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-500">
                Profil: {detailRun.profile} · Target: {detailRun.target_url}
                {detailRun.health_score !== null &&
                detailRun.health_score !== undefined
                  ? ` · Skor Kesehatan: ${detailRun.health_score}/100`
                  : ''}
              </p>
            </div>
            {detailRun.status === 'queued' || detailRun.status === 'running' ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void handleCancel(detailRun.id)}
                disabled={cancelMutation.isPending}
              >
                <Square className="mr-1.5 size-3.5" aria-hidden />
                Batalkan Scan
              </Button>
            ) : null}
          </CardHeader>
          <CardContent className="space-y-3">
            {detailRun.error_message ? (
              <p
                className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700"
                role="alert"
              >
                {detailRun.error_message}
              </p>
            ) : null}
            <div className="grid gap-2 sm:grid-cols-5">
              <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-center">
                <p className="text-xs text-rose-700">Kritis</p>
                <p className="text-lg font-bold text-rose-900">
                  {detailRun.critical_count}
                </p>
              </div>
              <div className="rounded-lg border border-orange-200 bg-orange-50 px-3 py-2 text-center">
                <p className="text-xs text-orange-700">Tinggi</p>
                <p className="text-lg font-bold text-orange-900">
                  {detailRun.high_count}
                </p>
              </div>
              <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-center">
                <p className="text-xs text-amber-800">Sedang</p>
                <p className="text-lg font-bold text-amber-900">
                  {detailRun.medium_count}
                </p>
              </div>
              <div className="rounded-lg border border-sky-200 bg-sky-50 px-3 py-2 text-center">
                <p className="text-xs text-sky-700">Rendah</p>
                <p className="text-lg font-bold text-sky-900">
                  {detailRun.low_count}
                </p>
              </div>
              <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-center">
                <p className="text-xs text-slate-600">Info</p>
                <p className="text-lg font-bold text-slate-900">
                  {detailRun.info_count}
                </p>
              </div>
            </div>

            {!detailRun.checks || detailRun.checks.length === 0 ? (
              <p className="text-sm text-slate-500">
                {detailRun.status === 'queued' || detailRun.status === 'running'
                  ? 'Menunggu hasil pemeriksaan per modul...'
                  : 'Belum ada detail modul pemeriksaan untuk scan ini.'}
              </p>
            ) : (
              <div className="divide-y divide-slate-100 rounded-lg border border-slate-200 bg-white">
                {detailRun.checks.map((chk) => (
                  <div
                    key={chk.id}
                    className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="flex items-start gap-2.5">
                      <CheckIcon status={chk.status} />
                      <div>
                        <p className="text-sm font-medium text-slate-900">
                          {getCheckLabel(chk.check_key)}
                        </p>
                        {chk.summary ? (
                          <p className="text-xs text-slate-600">
                            {chk.summary}
                          </p>
                        ) : null}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="text-xs text-slate-400">
                        {chk.duration_ms} ms
                      </span>
                      <span
                        className={cn(
                          'inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium',
                          CHECK_BADGE_CLASSES[chk.status],
                        )}
                      >
                        {CHECK_STATUS_LABELS[chk.status]}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader>
          <h3 className="text-base font-semibold text-slate-950">
            Riwayat Scan
          </h3>
        </CardHeader>
        <CardContent>
          {listQuery.isLoading ? (
            <p className="text-sm text-slate-500">Memuat riwayat scan...</p>
          ) : runs.length === 0 ? (
            <p className="text-sm text-slate-500">
              Belum ada scan yang dijalankan untuk website ini.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 text-xs uppercase text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Waktu</th>
                    <th className="px-3 py-2">Profil</th>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2">Skor</th>
                    <th className="px-3 py-2">Aksi</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {runs.map((run) => (
                    <tr key={run.id} className="hover:bg-slate-50">
                      <td className="px-3 py-2 text-slate-700">
                        {new Date(run.created_at).toLocaleString('id-ID')}
                      </td>
                      <td className="px-3 py-2 font-medium text-slate-900">
                        {run.profile}
                      </td>
                      <td className="px-3 py-2">
                        <span
                          className={cn(
                            'inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium',
                            SCAN_BADGE_CLASSES[run.status],
                          )}
                        >
                          {SCAN_STATUS_LABELS[run.status]}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-slate-700">
                        {run.health_score ?? '-'}
                      </td>
                      <td className="px-3 py-2">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => setSelectedRunId(run.id)}
                        >
                          Lihat Detail
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
