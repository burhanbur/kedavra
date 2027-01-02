import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CalendarClock, Trash2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  schedulesApi,
  type ScanSchedule,
  type ScheduleProfile,
} from '@/features/schedules/api/schedules-api'
import { normalizeApiError } from '@/lib/api-error'

interface AssetSchedulesPanelProps {
  assetId: string
  verificationStatus: string
}

const CRON_PRESETS = [
  { label: 'Setiap 15 menit (UTC)', value: '*/15 * * * *' },
  { label: 'Setiap jam (UTC)', value: '0 * * * *' },
  { label: 'Harian 02:00 UTC', value: '0 2 * * *' },
  { label: 'Mingguan Senin 03:00 UTC', value: '0 3 * * 1' },
]

function formatTime(iso: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('id-ID', { timeZone: 'UTC' }) + ' UTC'
}

export function AssetSchedulesPanel({
  assetId,
  verificationStatus,
}: AssetSchedulesPanelProps) {
  const queryClient = useQueryClient()
  const [cronExpr, setCronExpr] = useState('0 2 * * *')
  const [profile, setProfile] = useState<ScheduleProfile>('safe')
  const [feedback, setFeedback] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const isVerified = verificationStatus === 'verified'

  const schedulesQuery = useQuery({
    queryKey: ['schedules', assetId],
    queryFn: () => schedulesApi.list(assetId),
    enabled: Boolean(assetId),
  })

  const createMutation = useMutation({
    mutationFn: () =>
      schedulesApi.create(assetId, {
        cron_expr: cronExpr.trim(),
        profile,
        is_enabled: true,
      }),
    onSuccess: () => {
      setErrorMsg(null)
      setFeedback('Jadwal scan otomatis berhasil dibuat.')
      void queryClient.invalidateQueries({ queryKey: ['schedules', assetId] })
    },
    onError: (err) => {
      setFeedback(null)
      setErrorMsg(normalizeApiError(err).message)
    },
  })

  const toggleMutation = useMutation({
    mutationFn: (sched: ScanSchedule) =>
      schedulesApi.update(assetId, sched.id, { is_enabled: !sched.is_enabled }),
    onSuccess: (updated) => {
      setErrorMsg(null)
      setFeedback(
        updated.is_enabled
          ? 'Jadwal scan diaktifkan kembali.'
          : 'Jadwal scan dijeda.',
      )
      void queryClient.invalidateQueries({ queryKey: ['schedules', assetId] })
    },
    onError: (err) => {
      setFeedback(null)
      setErrorMsg(normalizeApiError(err).message)
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (scheduleId: string) => schedulesApi.remove(assetId, scheduleId),
    onSuccess: () => {
      setErrorMsg(null)
      setFeedback('Jadwal scan dihapus.')
      void queryClient.invalidateQueries({ queryKey: ['schedules', assetId] })
    },
    onError: (err) => {
      setFeedback(null)
      setErrorMsg(normalizeApiError(err).message)
    },
  })

  function handleCreate() {
    setFeedback(null)
    setErrorMsg(null)
    if (!cronExpr.trim()) {
      setErrorMsg('Ekspresi cron wajib diisi.')
      return
    }
    createMutation.mutate()
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row items-center gap-2">
          <CalendarClock className="size-5 text-indigo-600" aria-hidden />
          <div>
            <h2 className="text-base font-semibold text-slate-950">
              Jadwal Monitoring Otomatis
            </h2>
            <p className="text-xs text-slate-500">
              Menjalankan scan keamanan &amp; anti-judol secara berkala (minimal jeda 15 menit). Profil <code>active</code> diblokir dari penjadwalan otomatis.
            </p>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          {!isVerified ? (
            <p
              className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800"
              role="alert"
            >
              Website belum terverifikasi kepemilikannya. Verifikasi domain terlebih dahulu sebelum membuat jadwal otomatis.
            </p>
          ) : null}

          <div className="flex flex-wrap gap-2">
            {CRON_PRESETS.map((preset) => (
              <Button
                key={preset.value}
                type="button"
                variant={cronExpr === preset.value ? 'default' : 'outline'}
                size="sm"
                onClick={() => setCronExpr(preset.value)}
              >
                {preset.label}
              </Button>
            ))}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor="sched-cron" className="block text-sm font-medium text-slate-700">
                Ekspresi Cron (5 kolom UTC)
              </label>
              <input
                id="sched-cron"
                type="text"
                value={cronExpr}
                onChange={(e) => setCronExpr(e.target.value)}
                placeholder="0 2 * * *"
                className="h-10 w-full rounded-lg border border-slate-300 bg-white px-3 font-mono text-sm"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="sched-profile" className="block text-sm font-medium text-slate-700">
                Profil Scan
              </label>
              <select
                id="sched-profile"
                value={profile}
                onChange={(e) => setProfile(e.target.value as ScheduleProfile)}
                className="h-10 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm"
              >
                <option value="passive">Passive (header, TLS, baseline)</option>
                <option value="safe">Safe (termasuk anti-judol &amp; cloaking)</option>
                <option value="standard">Standard (Nuclei — hanya jalan bila aktif di server)</option>
              </select>
            </div>
          </div>

          {profile === 'standard' ? (
            <p className="text-xs text-amber-800">
              Catatan: runner Nuclei nonaktif secara default di server; jadwal <code>standard</code> akan dilewati otomatis sampai isolasi runtime diaktifkan.
            </p>
          ) : null}

          <Button
            type="button"
            onClick={handleCreate}
            disabled={!isVerified || createMutation.isPending}
          >
            {createMutation.isPending ? 'Menyimpan...' : 'Tambah Jadwal'}
          </Button>

          {feedback ? (
            <p className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800" role="status">
              {feedback}
            </p>
          ) : null}
          {errorMsg ? (
            <p className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700" role="alert">
              {errorMsg}
            </p>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <h3 className="text-base font-semibold text-slate-950">Daftar Jadwal Aktif</h3>
        </CardHeader>
        <CardContent className="space-y-2">
          {schedulesQuery.isLoading ? (
            <p className="text-sm text-slate-500">Memuat jadwal...</p>
          ) : (schedulesQuery.data?.length ?? 0) === 0 ? (
            <p className="text-sm text-slate-500">Belum ada jadwal monitoring untuk website ini.</p>
          ) : (
            schedulesQuery.data?.map((sched) => (
              <div
                key={sched.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 p-3"
              >
                <div className="space-y-0.5">
                  <p className="text-sm font-medium text-slate-900">
                    <span className="font-mono">{sched.cron_expr}</span> · {sched.profile} ·{' '}
                    <span className={sched.is_enabled ? 'text-emerald-700' : 'text-slate-500'}>
                      {sched.is_enabled ? 'Aktif' : 'Dijeda'}
                    </span>
                  </p>
                  <p className="text-xs text-slate-500">
                    Berikutnya: {formatTime(sched.next_run_at)} · Terakhir: {formatTime(sched.last_run_at)}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => toggleMutation.mutate(sched)}
                    disabled={toggleMutation.isPending}
                  >
                    {sched.is_enabled ? 'Jeda' : 'Aktifkan'}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    aria-label={`Hapus jadwal ${sched.cron_expr}`}
                    onClick={() => deleteMutation.mutate(sched.id)}
                    disabled={deleteMutation.isPending}
                  >
                    <Trash2 className="size-4 text-rose-600" aria-hidden />
                  </Button>
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  )
}
