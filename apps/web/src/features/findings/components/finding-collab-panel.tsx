import { useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, MessageSquare, Paperclip, Trash2, Upload } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  ALLOWED_EVIDENCE_EXTENSIONS,
  MAX_EVIDENCE_BYTES,
  findingCollabApi,
  type FindingEvidence,
} from '@/features/findings/api/finding-collab-api'
import { normalizeApiError } from '@/lib/api-error'

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

interface FindingCollabPanelProps {
  findingId: string
}

export function FindingCollabPanel({ findingId }: FindingCollabPanelProps) {
  const queryClient = useQueryClient()
  const fileInputRef = useRef<HTMLInputElement | null>(null)
  const [body, setBody] = useState('')
  const [feedback, setFeedback] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const commentsQuery = useQuery({
    queryKey: ['findings', findingId, 'comments'],
    queryFn: () => findingCollabApi.listComments(findingId),
    enabled: Boolean(findingId),
  })

  const evidencesQuery = useQuery({
    queryKey: ['findings', findingId, 'evidences'],
    queryFn: () => findingCollabApi.listEvidences(findingId),
    enabled: Boolean(findingId),
  })

  const createComment = useMutation({
    mutationFn: (text: string) => findingCollabApi.createComment(findingId, text),
    onSuccess: () => {
      setBody('')
      setFeedback('Komentar berhasil ditambahkan.')
      void queryClient.invalidateQueries({
        queryKey: ['findings', findingId, 'comments'],
      })
    },
    onError: (err) => setErrorMsg(normalizeApiError(err).message),
  })

  const deleteComment = useMutation({
    mutationFn: (commentId: string) =>
      findingCollabApi.deleteComment(findingId, commentId),
    onSuccess: () => {
      setFeedback('Komentar berhasil dihapus.')
      void queryClient.invalidateQueries({
        queryKey: ['findings', findingId, 'comments'],
      })
    },
    onError: (err) => setErrorMsg(normalizeApiError(err).message),
  })

  const uploadEvidence = useMutation({
    mutationFn: (file: File) => findingCollabApi.uploadEvidence(findingId, file),
    onSuccess: () => {
      if (fileInputRef.current) fileInputRef.current.value = ''
      setFeedback('Bukti PoC berhasil diunggah.')
      void queryClient.invalidateQueries({
        queryKey: ['findings', findingId, 'evidences'],
      })
    },
    onError: (err) => setErrorMsg(normalizeApiError(err).message),
  })

  const deleteEvidence = useMutation({
    mutationFn: (evidenceId: string) =>
      findingCollabApi.deleteEvidence(findingId, evidenceId),
    onSuccess: () => {
      setFeedback('Bukti PoC berhasil dihapus.')
      void queryClient.invalidateQueries({
        queryKey: ['findings', findingId, 'evidences'],
      })
    },
    onError: (err) => setErrorMsg(normalizeApiError(err).message),
  })

  function handleSubmitComment() {
    setFeedback(null)
    setErrorMsg(null)
    const trimmed = body.trim()
    if (!trimmed) {
      setErrorMsg('Isi komentar wajib diisi.')
      return
    }
    createComment.mutate(trimmed)
  }

  function handleFileChange(event: React.ChangeEvent<HTMLInputElement>) {
    setFeedback(null)
    setErrorMsg(null)
    const file = event.target.files?.[0]
    if (!file) return
    const lowerName = file.name.toLowerCase()
    const allowedExt = ALLOWED_EVIDENCE_EXTENSIONS.some((ext) =>
      lowerName.endsWith(ext),
    )
    if (!allowedExt) {
      setErrorMsg(
        'Jenis file tidak diizinkan. Gunakan PNG, JPEG, WebP, PDF, atau TXT.',
      )
      event.target.value = ''
      return
    }
    if (file.size <= 0 || file.size > MAX_EVIDENCE_BYTES) {
      setErrorMsg('Ukuran file harus di antara 1 byte dan 2 MB.')
      event.target.value = ''
      return
    }
    uploadEvidence.mutate(file)
  }

  async function handleDownload(evidence: FindingEvidence) {
    setFeedback(null)
    setErrorMsg(null)
    try {
      await findingCollabApi.downloadEvidence(findingId, evidence)
    } catch (err) {
      setErrorMsg(normalizeApiError(err).message)
    }
  }

  const comments = commentsQuery.data ?? []
  const evidences = evidencesQuery.data ?? []

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader className="flex flex-row items-center gap-2">
          <MessageSquare className="size-5 text-indigo-600" aria-hidden />
          <div>
            <h2 className="text-base font-semibold text-slate-950">
              Diskusi &amp; Catatan Perbaikan ({comments.length})
            </h2>
            <p className="text-xs text-slate-500">
              Catatan progres ditampilkan sebagai teks aman.
            </p>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <label htmlFor="finding-comment-input" className="sr-only">
              Tambah komentar perbaikan
            </label>
            <textarea
              id="finding-comment-input"
              value={body}
              onChange={(e) => setBody(e.target.value)}
              rows={3}
              maxLength={4000}
              placeholder="Tulis progres perbaikan atau catatan koordinasi..."
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none"
            />
            <div className="flex justify-end">
              <Button
                type="button"
                size="sm"
                onClick={handleSubmitComment}
                disabled={createComment.isPending}
              >
                {createComment.isPending ? 'Menyimpan...' : 'Kirim Komentar'}
              </Button>
            </div>
          </div>

          {commentsQuery.isLoading ? (
            <p className="text-sm text-slate-500">Memuat komentar...</p>
          ) : comments.length === 0 ? (
            <p className="text-sm text-slate-500">Belum ada komentar.</p>
          ) : (
            <ul className="space-y-3">
              {comments.map((comment) => (
                <li
                  key={comment.id}
                  className="rounded-lg border border-slate-200 bg-slate-50 p-3"
                >
                  <div className="flex items-start justify-between gap-2">
                    <p className="text-xs font-medium text-slate-700">
                      {comment.author_name} ·{' '}
                      <span className="font-normal text-slate-500">
                        {new Date(comment.created_at).toLocaleString('id-ID')}
                      </span>
                    </p>
                    <button
                      type="button"
                      onClick={() => deleteComment.mutate(comment.id)}
                      className="text-slate-400 hover:text-rose-600"
                      aria-label={`Hapus komentar ${comment.id}`}
                    >
                      <Trash2 className="size-3.5" aria-hidden />
                    </button>
                  </div>
                  <p className="mt-1 whitespace-pre-wrap break-words text-sm text-slate-800">
                    {comment.body}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row items-center gap-2">
          <Paperclip className="size-5 text-emerald-600" aria-hidden />
          <div>
            <h2 className="text-base font-semibold text-slate-950">
              Lampiran Bukti PoC ({evidences.length})
            </h2>
            <p className="text-xs text-slate-500">
              Hanya PNG, JPEG, WebP, PDF, atau TXT (maks 2 MB). HTML/SVG ditolak.
            </p>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={fileInputRef}
              id="finding-evidence-file"
              type="file"
              accept=".png,.jpg,.jpeg,.webp,.pdf,.txt"
              onChange={handleFileChange}
              className="block w-full text-xs text-slate-600 file:mr-3 file:rounded-lg file:border file:border-slate-300 file:bg-white file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-700 hover:file:bg-slate-50"
              disabled={uploadEvidence.isPending}
            />
            {uploadEvidence.isPending ? (
              <span className="inline-flex items-center gap-1 text-xs text-slate-500">
                <Upload className="size-3.5 animate-pulse" aria-hidden />
                Mengunggah...
              </span>
            ) : null}
          </div>

          {evidencesQuery.isLoading ? (
            <p className="text-sm text-slate-500">Memuat lampiran...</p>
          ) : evidences.length === 0 ? (
            <p className="text-sm text-slate-500">Belum ada bukti PoC.</p>
          ) : (
            <ul className="space-y-2">
              {evidences.map((ev) => (
                <li
                  key={ev.id}
                  className="flex items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2"
                >
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium text-slate-900">
                      {ev.original_name}
                    </p>
                    <p className="text-xs text-slate-500">
                      {ev.mime_type} · {formatBytes(ev.size_bytes)} ·{' '}
                      {ev.uploader_name}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => void handleDownload(ev)}
                    >
                      <Download className="mr-1 size-3.5" aria-hidden />
                      Unduh
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => deleteEvidence.mutate(ev.id)}
                      aria-label={`Hapus bukti ${ev.original_name}`}
                    >
                      <Trash2 className="size-3.5 text-rose-600" aria-hidden />
                    </Button>
                  </div>
                </li>
              ))}
            </ul>
          )}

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
    </div>
  )
}
