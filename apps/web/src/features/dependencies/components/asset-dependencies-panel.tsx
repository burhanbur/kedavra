import { useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PackageCheck, Upload } from 'lucide-react'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  ALLOWED_MANIFEST_NAMES,
  MAX_MANIFEST_BYTES,
  dependenciesApi,
} from '@/features/dependencies/api/dependencies-api'
import { normalizeApiError } from '@/lib/api-error'

interface AssetDependenciesPanelProps {
  assetId: string
}

export function AssetDependenciesPanel({ assetId }: AssetDependenciesPanelProps) {
  const queryClient = useQueryClient()
  const fileRef = useRef<HTMLInputElement | null>(null)
  const [feedback, setFeedback] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const listQuery = useQuery({
    queryKey: ['assets', assetId, 'dependencies'],
    queryFn: () => dependenciesApi.listByAsset(assetId),
    enabled: Boolean(assetId),
  })

  const uploadMutation = useMutation({
    mutationFn: (file: File) => dependenciesApi.uploadAndScan(assetId, file),
    onSuccess: (res) => {
      if (fileRef.current) fileRef.current.value = ''
      if (res.status === 'failed') {
        setErrorMsg(
          res.error_message ??
            'Audit dependency gagal diproses (periksa status OSV_ENABLED di server).',
        )
      } else {
        setFeedback(
          `Audit ${res.manifest_name} selesai: ${res.total_packages} paket diperiksa, ${res.vulnerable_count} kerentanan ditemukan.`,
        )
      }
      void queryClient.invalidateQueries({
        queryKey: ['assets', assetId, 'dependencies'],
      })
      void queryClient.invalidateQueries({ queryKey: ['findings'] })
    },
    onError: (err) => setErrorMsg(normalizeApiError(err).message),
  })

  function handleFileChange(event: React.ChangeEvent<HTMLInputElement>) {
    setFeedback(null)
    setErrorMsg(null)
    const file = event.target.files?.[0]
    if (!file) return
    const lowerName = file.name.toLowerCase()
    if (!ALLOWED_MANIFEST_NAMES.includes(lowerName)) {
      setErrorMsg(
        'Nama file tidak didukung. Gunakan composer.lock, package-lock.json, go.sum, atau requirements.txt.',
      )
      event.target.value = ''
      return
    }
    if (file.size <= 0 || file.size > MAX_MANIFEST_BYTES) {
      setErrorMsg('Ukuran manifest harus di antara 1 byte dan 2 MB.')
      event.target.value = ''
      return
    }
    uploadMutation.mutate(file)
  }

  const scans = listQuery.data ?? []

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row items-center gap-2">
          <PackageCheck className="size-5 text-indigo-600" aria-hidden />
          <div>
            <h2 className="text-base font-semibold text-slate-950">
              Audit Lockfile Dependency (OWASP A03:2025)
            </h2>
            <p className="text-xs text-slate-500">
              Unggah <code>composer.lock</code>, <code>package-lock.json</code>,{' '}
              <code>go.sum</code>, atau <code>requirements.txt</code> (maks 2 MB).
              Source code dan isi file lock tidak pernah disimpan.
            </p>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <input
            ref={fileRef}
            id="dependency-manifest-file"
            type="file"
            accept=".lock,.json,.sum,.txt"
            onChange={handleFileChange}
            disabled={uploadMutation.isPending}
            className="block w-full text-xs text-slate-600 file:mr-3 file:rounded-lg file:border file:border-slate-300 file:bg-white file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-700 hover:file:bg-slate-50"
          />
          {uploadMutation.isPending ? (
            <p className="inline-flex items-center gap-1.5 text-xs text-slate-500">
              <Upload className="size-3.5 animate-pulse" aria-hidden />
              Memeriksa daftar paket ke OSV API...
            </p>
          ) : null}
          {feedback ? (
            <p
              className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800"
              role="status"
            >
              {feedback}
            </p>
          ) : null}
          {errorMsg ? (
            <p
              className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700"
              role="alert"
            >
              {errorMsg}
            </p>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <h3 className="text-base font-semibold text-slate-950">
            Riwayat Audit Dependency ({scans.length})
          </h3>
        </CardHeader>
        <CardContent>
          {listQuery.isLoading ? (
            <p className="text-sm text-slate-500">Memuat riwayat...</p>
          ) : scans.length === 0 ? (
            <p className="text-sm text-slate-500">
              Belum ada audit lockfile untuk website ini.
            </p>
          ) : (
            <ul className="space-y-2">
              {scans.map((scan) => (
                <li
                  key={scan.id}
                  className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-sm font-medium text-slate-900">
                      {scan.manifest_name}{' '}
                      <span className="font-normal text-slate-500">
                        ({scan.ecosystem})
                      </span>
                    </p>
                    <span className="rounded-full border border-slate-300 bg-white px-2 py-0.5 text-xs font-medium text-slate-700">
                      {scan.status}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-600">
                    Paket: {scan.total_packages} · Rentan: {scan.vulnerable_count}{' '}
                    · SHA-256: <span className="font-mono">{scan.manifest_hash.slice(0, 12)}</span> ·{' '}
                    {new Date(scan.created_at).toLocaleString('id-ID')}
                  </p>
                  {scan.error_message ? (
                    <p className="mt-1 text-xs text-rose-700">
                      {scan.error_message}
                    </p>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
