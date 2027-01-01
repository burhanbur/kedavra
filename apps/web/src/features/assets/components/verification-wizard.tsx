import { useState } from 'react'
import {
  Check,
  CheckCircle2,
  Copy,
  RefreshCw,
  ShieldCheck,
  ShieldAlert,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import { cn } from '@/lib/utils'
import {
  useCheckVerification,
  useCreateVerificationChallenge,
  useVerifications,
} from '@/features/assets/hooks/use-verifications'
import type { Asset } from '@/features/assets/schemas/asset.schema'
import {
  VERIFICATION_METHOD_OPTIONS,
  type VerificationChallenge,
  type VerificationMethod,
  type VerificationRecordStatus,
} from '@/features/assets/schemas/verification.schema'

const recordStatusStyles: Record<
  VerificationRecordStatus,
  { label: string; className: string }
> = {
  pending: {
    label: 'Menunggu Cek',
    className: 'bg-amber-50 text-amber-700 ring-amber-200',
  },
  verified: {
    label: 'Terverifikasi',
    className: 'bg-emerald-50 text-emerald-700 ring-emerald-200',
  },
  failed: {
    label: 'Gagal',
    className: 'bg-rose-50 text-rose-700 ring-rose-200',
  },
  expired: {
    label: 'Kedaluwarsa',
    className: 'bg-slate-100 text-slate-600 ring-slate-200',
  },
}

function getMethodLabel(method: VerificationMethod): string {
  return (
    VERIFICATION_METHOD_OPTIONS.find((item) => item.value === method)?.label ??
    method
  )
}

function formatDateTime(iso: string): string {
  return new Date(iso).toLocaleString('id-ID', {
    dateStyle: 'medium',
    timeStyle: 'short',
  })
}

function CopyField({
  label,
  value,
}: Readonly<{ label: string; value: string }>) {
  const [copied, setCopied] = useState(false)

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      setCopied(false)
    }
  }

  return (
    <div className="space-y-1">
      <p className="text-xs font-medium text-slate-600">{label}</p>
      <div className="flex items-center gap-2">
        <code className="block flex-1 overflow-x-auto rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-900">
          {value}
        </code>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void handleCopy()}
        >
          {copied ? (
            <>
              <Check className="size-3.5 text-emerald-600" aria-hidden />
              Disalin
            </>
          ) : (
            <>
              <Copy className="size-3.5" aria-hidden />
              Salin
            </>
          )}
        </Button>
      </div>
    </div>
  )
}

export function VerificationWizard({ asset }: Readonly<{ asset: Asset }>) {
  const [selectedMethod, setSelectedMethod] =
    useState<VerificationMethod>('dns_txt')
  const [activeChallenge, setActiveChallenge] =
    useState<VerificationChallenge | null>(null)

  const historyQuery = useVerifications(asset.id)
  const createMutation = useCreateVerificationChallenge(asset.id)
  const checkMutation = useCheckVerification(asset.id)

  async function handleCreateChallenge() {
    const challenge = await createMutation.mutateAsync(selectedMethod)
    setActiveChallenge(challenge)
  }

  async function handleCheck(verificationId: string) {
    const result = await checkMutation.mutateAsync(verificationId)
    if (result.status === 'verified' || result.status === 'expired') {
      setActiveChallenge((current) =>
        current && current.id === verificationId ? null : current,
      )
    }
  }

  const latestRecord = historyQuery.data?.[0] ?? null

  return (
    <Card>
      <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-start gap-3">
          {asset.verification_status === 'verified' ? (
            <ShieldCheck
              className="mt-0.5 size-5 shrink-0 text-emerald-600"
              aria-hidden
            />
          ) : (
            <ShieldAlert
              className="mt-0.5 size-5 shrink-0 text-amber-600"
              aria-hidden
            />
          )}
          <div>
            <h2 className="text-base font-semibold text-slate-950">
              Verifikasi Kepemilikan Domain
            </h2>
            <p className="text-sm text-slate-600">
              {asset.verification_status === 'verified'
                ? 'Domain ini sudah terverifikasi milik kamu. Kamu bisa memverifikasi ulang kapan saja.'
                : 'Pilih satu cara di bawah untuk membuktikan kamu pengelola resmi website ini sebelum menjalankan scan.'}
            </p>
          </div>
        </div>
        {asset.verified_at ? (
          <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-50 px-3 py-1 text-xs font-medium text-emerald-700 ring-1 ring-emerald-200 ring-inset">
            <CheckCircle2 className="size-3.5" aria-hidden />
            Terverifikasi {formatDateTime(asset.verified_at)}
          </span>
        ) : null}
      </CardHeader>

      <CardContent className="space-y-6">
        <div className="space-y-3">
          <p className="text-sm font-medium text-slate-800">
            1. Pilih metode verifikasi
          </p>
          <div className="grid gap-3 md:grid-cols-3">
            {VERIFICATION_METHOD_OPTIONS.map((option) => {
              const selected = selectedMethod === option.value
              return (
                <button
                  key={option.value}
                  type="button"
                  onClick={() => setSelectedMethod(option.value)}
                  className={cn(
                    'rounded-xl border p-4 text-left transition-colors',
                    selected
                      ? 'border-indigo-500 bg-indigo-50/60 ring-1 ring-indigo-500'
                      : 'border-slate-200 bg-white hover:border-slate-300',
                  )}
                >
                  <p className="text-sm font-semibold text-slate-950">
                    {option.label}
                  </p>
                  <p className="mt-1 text-xs text-slate-600">
                    {option.description}
                  </p>
                </button>
              )
            })}
          </div>
          <div>
            <Button
              type="button"
              disabled={createMutation.isPending}
              onClick={() => void handleCreateChallenge()}
            >
              {createMutation.isPending
                ? 'Membuat kode...'
                : 'Buat Kode Verifikasi'}
            </Button>
          </div>
        </div>

        {activeChallenge ? (
          <div className="space-y-4 rounded-xl border border-indigo-200 bg-indigo-50/40 p-4">
            <div className="space-y-1">
              <p className="text-sm font-semibold text-slate-950">
                2. Pasang kode berikut ({getMethodLabel(activeChallenge.method)}
                )
              </p>
              <p className="text-xs text-amber-800">
                Kode ini hanya ditampilkan sekali untuk keamanan (server hanya
                menyimpan hash SHA-256). Berlaku hingga{' '}
                {formatDateTime(activeChallenge.expires_at)}.
              </p>
            </div>

            {activeChallenge.method === 'dns_txt' ? (
              <div className="space-y-3">
                <p className="text-xs text-slate-700">
                  Tambahkan record bertipe <strong>TXT</strong> pada pengaturan
                  DNS domain kamu:
                </p>
                <CopyField
                  label="Nama / Host Record"
                  value={activeChallenge.instructions.dns_record_name ?? ''}
                />
                <CopyField
                  label="Nilai (Value)"
                  value={activeChallenge.instructions.dns_record_value ?? ''}
                />
              </div>
            ) : null}

            {activeChallenge.method === 'http_well_known' ? (
              <div className="space-y-3">
                <p className="text-xs text-slate-700">
                  Buat file teks yang dapat diakses publik pada URL di bawah
                  dengan isi persis seperti kode ini:
                </p>
                <CopyField
                  label="URL File Verifikasi"
                  value={activeChallenge.instructions.file_url ?? ''}
                />
                <CopyField
                  label="Isi File (.txt)"
                  value={activeChallenge.instructions.file_content ?? ''}
                />
              </div>
            ) : null}

            {activeChallenge.method === 'meta_tag' ? (
              <div className="space-y-3">
                <p className="text-xs text-slate-700">
                  Tempel tag berikut di dalam bagian <code>&lt;head&gt;</code>{' '}
                  halaman <strong>{activeChallenge.instructions.meta_tag_url}</strong>:
                </p>
                <CopyField
                  label="Tag Meta HTML"
                  value={activeChallenge.instructions.meta_tag_html ?? ''}
                />
              </div>
            ) : null}

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <Button
                type="button"
                disabled={checkMutation.isPending}
                onClick={() => void handleCheck(activeChallenge.id)}
              >
                <RefreshCw
                  className={cn(
                    'size-4',
                    checkMutation.isPending ? 'animate-spin' : '',
                  )}
                  aria-hidden
                />
                {checkMutation.isPending
                  ? 'Memeriksa...'
                  : 'Cek Verifikasi Sekarang'}
              </Button>
            </div>
          </div>
        ) : null}

        {latestRecord && latestRecord.status === 'failed' && latestRecord.last_error ? (
          <div
            className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800"
            role="alert"
          >
            <p className="font-medium">Pengecekan terakhir gagal</p>
            <p className="mt-0.5 text-xs">{latestRecord.last_error}</p>
          </div>
        ) : null}

        <div className="space-y-2">
          <p className="text-sm font-medium text-slate-800">
            Riwayat Verifikasi
          </p>
          {historyQuery.isLoading ? (
            <p className="text-xs text-slate-500">Memuat riwayat...</p>
          ) : historyQuery.isError ? (
            <p className="text-xs text-rose-600" role="alert">
              Gagal memuat riwayat verifikasi.
            </p>
          ) : !historyQuery.data || historyQuery.data.length === 0 ? (
            <p className="text-xs text-slate-500">
              Belum ada percobaan verifikasi untuk website ini.
            </p>
          ) : (
            <div className="divide-y divide-slate-200 rounded-xl border border-slate-200">
              {historyQuery.data.map((record) => {
                const badge = recordStatusStyles[record.status]
                return (
                  <div
                    key={record.id}
                    className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium text-slate-900">
                          {getMethodLabel(record.method)}
                        </span>
                        <span
                          className={cn(
                            'inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset',
                            badge.className,
                          )}
                        >
                          {badge.label}
                        </span>
                      </div>
                      <p className="text-xs text-slate-500">
                        Dibuat {formatDateTime(record.created_at)} · Berlaku s/d{' '}
                        {formatDateTime(record.expires_at)}
                      </p>
                      {record.last_error ? (
                        <p className="text-xs text-rose-700">
                          {record.last_error}
                        </p>
                      ) : null}
                    </div>
                    {record.status === 'pending' || record.status === 'failed' ? (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={checkMutation.isPending}
                        onClick={() => void handleCheck(record.id)}
                      >
                        <RefreshCw className="size-3.5" aria-hidden />
                        Cek Ulang
                      </Button>
                    ) : null}
                  </div>
                )
              })}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  )
}
