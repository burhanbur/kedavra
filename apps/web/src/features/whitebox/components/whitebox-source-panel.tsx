import { useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FolderGit2, Trash2, Upload } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  MAX_ZIP_BYTES,
  whiteboxSastApi,
  type GitProvider,
} from '@/features/whitebox/api/whitebox-sast-api'
import { normalizeApiError } from '@/lib/api-error'

interface WhiteboxSourcePanelProps {
  assetId: string
}

export function WhiteboxSourcePanel({ assetId }: WhiteboxSourcePanelProps) {
  const queryClient = useQueryClient()
  const zipRef = useRef<HTMLInputElement | null>(null)
  const [provider, setProvider] = useState<GitProvider>('github')
  const [repoUrl, setRepoUrl] = useState('')
  const [branch, setBranch] = useState('main')
  const [token, setToken] = useState('')
  const [feedback, setFeedback] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const reposQuery = useQuery({
    queryKey: ['assets', assetId, 'repositories'],
    queryFn: () => whiteboxSastApi.listRepositories(assetId),
    enabled: Boolean(assetId),
  })

  const scansQuery = useQuery({
    queryKey: ['assets', assetId, 'whitebox-scans'],
    queryFn: () => whiteboxSastApi.listScans(assetId),
    enabled: Boolean(assetId),
  })

  const addRepo = useMutation({
    mutationFn: () =>
      whiteboxSastApi.addRepository(assetId, {
        provider,
        repo_url: repoUrl.trim(),
        ...(branch.trim() ? { default_branch: branch.trim() } : {}),
        ...(token.trim() ? { token: token.trim() } : {}),
      }),
    onSuccess: () => {
      setRepoUrl('')
      setToken('') // Never retain raw PAT in React state after save.
      setFeedback('Repository read-only berhasil dihubungkan.')
      void queryClient.invalidateQueries({ queryKey: ['assets', assetId, 'repositories'] })
    },
    onError: (err) => setErrorMsg(normalizeApiError(err).message),
  })

  const deleteRepo = useMutation({
    mutationFn: (repoId: string) => whiteboxSastApi.deleteRepository(assetId, repoId),
    onSuccess: () => {
      setFeedback('Repository berhasil dihapus.')
      void queryClient.invalidateQueries({ queryKey: ['assets', assetId, 'repositories'] })
    },
    onError: (err) => setErrorMsg(normalizeApiError(err).message),
  })

  const scanZip = useMutation({
    mutationFn: (file: File) => whiteboxSastApi.scanZip(assetId, file),
    onSuccess: (res) => {
      if (zipRef.current) zipRef.current.value = ''
      const purged = res.summary_json?.workspace_purged !== false
      if (res.status === 'failed') {
        setErrorMsg(
          purged
            ? (res.error_message ?? 'Scan SAST gagal diproses. Workspace sementara telah dihapus.')
            : `${res.error_message ?? 'Scan SAST gagal diproses.'} Pembersihan workspace sementara juga gagal.`,
        )
      } else if (!purged) {
        setErrorMsg(
          `Scan SAST selesai (${res.findings_count} temuan), namun pembersihan workspace sementara gagal dan perlu diperiksa.`,
        )
      } else {
        setFeedback(
          `Scan SAST ZIP selesai: ${res.findings_count} temuan ditemukan. Workspace & ZIP langsung dihapus.`,
        )
      }
      void queryClient.invalidateQueries({ queryKey: ['assets', assetId, 'whitebox-scans'] })
      void queryClient.invalidateQueries({ queryKey: ['findings'] })
    },
    onError: (err) => setErrorMsg(normalizeApiError(err).message),
  })

  function handleAddRepo() {
    setFeedback(null)
    setErrorMsg(null)
    if (!repoUrl.trim().toLowerCase().startsWith('https://')) {
      setErrorMsg('URL repository wajib menggunakan skema https://')
      return
    }
    addRepo.mutate()
  }

  function handleZipChange(event: React.ChangeEvent<HTMLInputElement>) {
    setFeedback(null)
    setErrorMsg(null)
    const file = event.target.files?.[0]
    if (!file) return
    if (!file.name.toLowerCase().endsWith('.zip')) {
      setErrorMsg('Hanya file arsip .zip yang diizinkan.')
      event.target.value = ''
      return
    }
    if (file.size <= 0 || file.size > MAX_ZIP_BYTES) {
      setErrorMsg('Ukuran ZIP maksimal 50 MB.')
      event.target.value = ''
      return
    }
    scanZip.mutate(file)
  }

  const repos = reposQuery.data ?? []
  const scans = scansQuery.data ?? []

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row items-center gap-2">
          <FolderGit2 className="size-5 text-indigo-600" aria-hidden />
          <div>
            <h2 className="text-base font-semibold text-slate-950">
              Repository Git Read-Only (HTTPS)
            </h2>
            <p className="text-xs text-slate-500">
              Token read-only dienkripsi AES-256-GCM dan tidak pernah ditampilkan kembali.
            </p>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 md:grid-cols-2">
            <select
              aria-label="Provider Git"
              value={provider}
              onChange={(e) => setProvider(e.target.value as GitProvider)}
              className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm"
            >
              <option value="github">GitHub</option>
              <option value="gitlab">GitLab</option>
              <option value="gitea">Gitea</option>
              <option value="generic">Git Internal (ALLOWED_GIT_HOSTS)</option>
            </select>
            <input
              type="text"
              aria-label="Branch Default"
              value={branch}
              onChange={(e) => setBranch(e.target.value)}
              placeholder="main"
              className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm"
            />
          </div>
          <input
            type="url"
            aria-label="URL Repository HTTPS"
            value={repoUrl}
            onChange={(e) => setRepoUrl(e.target.value)}
            placeholder="https://github.com/org/repo.git"
            className="h-10 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm"
          />
          <input
            type="password"
            aria-label="Token Read-Only (opsional)"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="PAT read-only (opsional, dikosongkan setelah simpan)"
            autoComplete="new-password"
            className="h-10 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm"
          />
          <Button type="button" onClick={handleAddRepo} disabled={addRepo.isPending}>
            {addRepo.isPending ? 'Menyimpan...' : 'Hubungkan Repository'}
          </Button>

          {repos.length > 0 ? (
            <ul className="space-y-2 pt-2">
              {repos.map((r) => (
                <li
                  key={r.id}
                  className="flex items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <p className="truncate font-medium text-slate-900">{r.repo_url}</p>
                    <p className="text-slate-500">
                      {r.provider} · branch: {r.default_branch} · token: {r.has_token ? 'Tersimpan terenkripsi' : 'Publik'}
                    </p>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => deleteRepo.mutate(r.id)}
                    aria-label={`Hapus repository ${r.repo_url}`}
                  >
                    <Trash2 className="size-3.5 text-rose-600" aria-hidden />
                  </Button>
                </li>
              ))}
            </ul>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row items-center gap-2">
          <Upload className="size-5 text-emerald-600" aria-hidden />
          <div>
            <h2 className="text-base font-semibold text-slate-950">
              Upload ZIP Source Code (SAST &amp; Secret Scan)
            </h2>
            <p className="text-xs text-slate-500">
              Maks 50 MB terkompresi (anti Zip-Slip/symlink/Zip-Bomb). Nilai secret tidak pernah disimpan; ZIP tidak disimpan; workspace sementara dibersihkan setelah scan.
            </p>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <input
            ref={zipRef}
            id="whitebox-zip-file"
            type="file"
            accept=".zip"
            onChange={handleZipChange}
            disabled={scanZip.isPending}
            className="block w-full text-xs text-slate-600 file:mr-3 file:rounded-lg file:border file:border-slate-300 file:bg-white file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-700 hover:file:bg-slate-50"
          />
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
          {scans.length === 0 ? (
            <p className="text-sm text-slate-500">Belum ada riwayat scan SAST.</p>
          ) : (
            <ul className="space-y-2">
              {scans.map((s) => (
                <li
                  key={s.id}
                  className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs"
                >
                  <p className="font-medium text-slate-900">
                    {s.input_type} · {s.status} · {s.findings_count} temuan
                  </p>
                  <p className="text-slate-500">
                    File diekstrak: {s.summary_json?.extracted_files ?? 0} · Dilewati: {s.summary_json?.skipped_files ?? 0} · Sensitif ditolak: {s.summary_json?.rejected_sensitive ?? 0} · {s.summary_json?.workspace_purged === false ? 'Workspace belum terhapus' : 'Workspace terhapus'} · {new Date(s.created_at).toLocaleString('id-ID')}
                  </p>
                  {s.error_message ? (
                    <p className="mt-1 text-rose-700">{s.error_message}</p>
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
