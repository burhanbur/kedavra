import { useState } from 'react'
import { KeyRound, ShieldAlert, Trash2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  useCreateGreyboxProfile,
  useDeleteGreyboxProfile,
  useGreyboxProfiles,
  useToggleGreyboxProfile,
} from '@/features/greybox/hooks/use-greybox'
import {
  GREYBOX_AUTH_TYPES,
  GREYBOX_AUTH_TYPE_LABELS,
  type GreyboxAuthType,
} from '@/features/greybox/schemas/greybox.schema'
import { normalizeApiError } from '@/lib/api-error'

function defaultExpiryLocal(): string {
  const dt = new Date(Date.now() + 24 * 60 * 60 * 1000)
  const offsetMs = dt.getTimezoneOffset() * 60 * 1000
  return new Date(dt.getTime() - offsetMs).toISOString().slice(0, 16)
}

export function GreyboxProfilesPanel({ assetId }: { assetId: string }) {
  const query = useGreyboxProfiles(assetId)
  const createMutation = useCreateGreyboxProfile(assetId)
  const toggleMutation = useToggleGreyboxProfile(assetId)
  const deleteMutation = useDeleteGreyboxProfile(assetId)

  const [name, setName] = useState('')
  const [authType, setAuthType] = useState<GreyboxAuthType>('bearer_token')
  const [secret, setSecret] = useState('')
  const [roleLabel, setRoleLabel] = useState('standard_user')
  const [expiresAt, setExpiresAt] = useState(defaultExpiryLocal)
  const [feedback, setFeedback] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setFeedback(null)
    setErrorMsg(null)
    const parsedDate = new Date(expiresAt)
    if (Number.isNaN(parsedDate.getTime())) {
      setErrorMsg('Tanggal kedaluwarsa tidak valid.')
      return
    }
    try {
      await createMutation.mutateAsync({
        name: name.trim(),
        auth_type: authType,
        secret,
        role_label: roleLabel.trim() || 'standard_user',
        expires_at: parsedDate.toISOString(),
      })
      setName('')
      setSecret('')
      setFeedback('Profil auth sementara berhasil disimpan secara terenkripsi.')
    } catch (error) {
      setErrorMsg(normalizeApiError(error).message)
    }
  }

  const items = query.data ?? []

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="space-y-2">
          <div className="flex items-center gap-2">
            <KeyRound className="size-4 text-indigo-600" aria-hidden />
            <h2 className="text-base font-semibold text-slate-950">
              Profil Auth Grey-Box (Sementara)
            </h2>
          </div>
          <div
            className="flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900"
            role="note"
          >
            <ShieldAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
            <p>
              <strong>Gunakan HANYA akun test non-admin</strong> dengan masa
              berlaku pendek (maks. 30 hari). Secret dienkripsi AES-256-GCM di
              server dan tidak pernah dikirim balik ke UI, log, maupun laporan.
            </p>
          </div>
        </CardHeader>
        <CardContent>
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3">
            {feedback ? (
              <p
                className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm text-emerald-800"
                role="status"
              >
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

            <div className="grid gap-3 md:grid-cols-2">
              <div className="space-y-1">
                <label
                  htmlFor="gb-name"
                  className="text-xs font-medium text-slate-700"
                >
                  Nama Profil
                </label>
                <input
                  id="gb-name"
                  type="text"
                  required
                  placeholder="mis. Akun Uji User Biasa"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="h-9 w-full rounded-lg border border-slate-300 px-3 text-sm text-slate-900"
                />
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="gb-type"
                  className="text-xs font-medium text-slate-700"
                >
                  Tipe Autentikasi
                </label>
                <select
                  id="gb-type"
                  value={authType}
                  onChange={(e) =>
                    setAuthType(e.target.value as GreyboxAuthType)
                  }
                  className="h-9 w-full rounded-lg border border-slate-300 bg-white px-2.5 text-sm text-slate-900"
                >
                  {GREYBOX_AUTH_TYPES.map((t) => (
                    <option key={t} value={t}>
                      {GREYBOX_AUTH_TYPE_LABELS[t]}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="gb-secret"
                  className="text-xs font-medium text-slate-700"
                >
                  Secret / Token (disembunyikan)
                </label>
                <input
                  id="gb-secret"
                  type="password"
                  required
                  autoComplete="off"
                  placeholder={
                    authType === 'custom_header'
                      ? 'X-Test-Key: nilai'
                      : authType === 'cookie'
                        ? 'session=nilai'
                        : 'token-akun-test'
                  }
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  className="h-9 w-full rounded-lg border border-slate-300 px-3 text-sm text-slate-900"
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="space-y-1">
                  <label
                    htmlFor="gb-role"
                    className="text-xs font-medium text-slate-700"
                  >
                    Label Role
                  </label>
                  <input
                    id="gb-role"
                    type="text"
                    value={roleLabel}
                    onChange={(e) => setRoleLabel(e.target.value)}
                    className="h-9 w-full rounded-lg border border-slate-300 px-3 text-sm text-slate-900"
                  />
                </div>
                <div className="space-y-1">
                  <label
                    htmlFor="gb-expires"
                    className="text-xs font-medium text-slate-700"
                  >
                    Kedaluwarsa
                  </label>
                  <input
                    id="gb-expires"
                    type="datetime-local"
                    required
                    value={expiresAt}
                    onChange={(e) => setExpiresAt(e.target.value)}
                    className="h-9 w-full rounded-lg border border-slate-300 px-2 text-xs text-slate-900"
                  />
                </div>
              </div>
            </div>

            <Button type="submit" size="sm" disabled={createMutation.isPending}>
              Simpan Profil Terenkripsi
            </Button>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <h3 className="text-sm font-semibold text-slate-950">
            Profil Tersimpan ({items.length})
          </h3>
        </CardHeader>
        <CardContent>
          {query.isLoading ? (
            <p className="text-sm text-slate-500">Memuat profil auth...</p>
          ) : items.length === 0 ? (
            <p className="text-sm text-slate-500">
              Belum ada profil auth grey-box untuk website ini.
            </p>
          ) : (
            <div className="divide-y divide-slate-100">
              {items.map((p) => (
                <div
                  key={p.id}
                  className="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-slate-900">
                        {p.name}
                      </span>
                      <span className="rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-700">
                        {GREYBOX_AUTH_TYPE_LABELS[p.auth_type]}
                      </span>
                      <span className="rounded bg-indigo-50 px-2 py-0.5 text-xs text-indigo-700">
                        {p.role_label}
                      </span>
                      {p.is_expired ? (
                        <span className="rounded bg-rose-50 px-2 py-0.5 text-xs font-medium text-rose-700">
                          Kedaluwarsa
                        </span>
                      ) : p.is_active ? (
                        <span className="rounded bg-emerald-50 px-2 py-0.5 text-xs font-medium text-emerald-700">
                          Aktif
                        </span>
                      ) : (
                        <span className="rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-600">
                          Nonaktif
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-500">
                      {p.secret_mask} · Berlaku hingga{' '}
                      {new Date(p.expires_at).toLocaleString('id-ID')}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={toggleMutation.isPending}
                      onClick={() =>
                        void toggleMutation.mutateAsync({
                          profileId: p.id,
                          isActive: !p.is_active,
                        })
                      }
                    >
                      {p.is_active ? 'Nonaktifkan' : 'Aktifkan'}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      aria-label={`Hapus ${p.name}`}
                      disabled={deleteMutation.isPending}
                      onClick={() => void deleteMutation.mutateAsync(p.id)}
                    >
                      <Trash2 className="size-4 text-rose-600" aria-hidden />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
