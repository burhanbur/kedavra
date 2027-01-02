import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, FileText, Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  reportsApi,
  type ReportFormat,
  type ReportItem,
} from '@/features/reports/api/reports-api'
import { normalizeApiError } from '@/lib/api-error'

const FORMAT_LABELS: Record<ReportFormat, string> = {
  pdf: 'PDF (siap kirim ke pimpinan)',
  html: 'HTML (ter-escape & aman)',
  markdown: 'Markdown (ramah dokumentasi/repo)',
}

interface AssetReportsPanelProps {
  assetId: string
}

export function AssetReportsPanel({ assetId }: AssetReportsPanelProps) {
  const queryClient = useQueryClient()
  const [format, setFormat] = useState<ReportFormat>('pdf')
  const [title, setTitle] = useState('')
  const [includeAI, setIncludeAI] = useState(true)
  const [feedback, setFeedback] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const listQuery = useQuery({
    queryKey: ['assets', assetId, 'reports'],
    queryFn: () => reportsApi.listByAsset(assetId),
    enabled: Boolean(assetId),
  })

  const generateMutation = useMutation({
    mutationFn: () =>
      reportsApi.generate(assetId, {
        format,
        ...(title.trim() ? { title: title.trim() } : {}),
        include_ai: includeAI,
      }),
    onSuccess: (created) => {
      setTitle('')
      setFeedback(`Laporan "${created.title}" (${created.format.toUpperCase()}) berhasil dibuat.`)
      void queryClient.invalidateQueries({ queryKey: ['assets', assetId, 'reports'] })
    },
    onError: (err) => setErrorMsg(normalizeApiError(err).message),
  })

  function handleGenerate() {
    setFeedback(null)
    setErrorMsg(null)
    generateMutation.mutate()
  }

  async function handleDownload(report: ReportItem) {
    setFeedback(null)
    setErrorMsg(null)
    try {
      await reportsApi.download(assetId, report)
    } catch (err) {
      setErrorMsg(normalizeApiError(err).message)
    }
  }

  const reports = listQuery.data ?? []

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row items-center gap-2">
          <FileText className="size-5 text-indigo-600" aria-hidden />
          <div>
            <h2 className="text-base font-semibold text-slate-950">
              Generate Laporan Keamanan
            </h2>
            <p className="text-xs text-slate-500">
              Mencakup skor kesehatan, matriks cakupan OWASP Top 10:2025, dan detail temuan tanpa klaim &ldquo;100% aman&rdquo; bila belum lengkap.
            </p>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 md:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor="report-format-select" className="block text-sm font-medium text-slate-700">
                Format Laporan
              </label>
              <select
                id="report-format-select"
                value={format}
                onChange={(e) => setFormat(e.target.value as ReportFormat)}
                className="h-10 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none"
              >
                <option value="pdf">{FORMAT_LABELS.pdf}</option>
                <option value="html">{FORMAT_LABELS.html}</option>
                <option value="markdown">{FORMAT_LABELS.markdown}</option>
              </select>
            </div>
            <div className="space-y-1">
              <label htmlFor="report-title-input" className="block text-sm font-medium text-slate-700">
                Judul Laporan (opsional)
              </label>
              <input
                id="report-title-input"
                type="text"
                maxLength={255}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Mis. Audit Keamanan Q1 2027"
                className="h-10 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none"
              />
            </div>
          </div>

          <label className="flex items-center gap-2 text-sm text-slate-700">
            <input
              type="checkbox"
              checked={includeAI}
              onChange={(e) => setIncludeAI(e.target.checked)}
              className="rounded border-slate-300"
            />
            Sertakan Ringkasan Eksekutif AI lokal (Ollama) bila sudah tersedia
          </label>

          <Button
            type="button"
            onClick={handleGenerate}
            disabled={generateMutation.isPending}
          >
            {generateMutation.isPending ? (
              <Loader2 className="mr-2 size-4 animate-spin" aria-hidden />
            ) : (
              <FileText className="mr-2 size-4" aria-hidden />
            )}
            {generateMutation.isPending ? 'Membuat Laporan...' : 'Buat Laporan'}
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
          <h3 className="text-base font-semibold text-slate-950">
            Riwayat Laporan ({reports.length})
          </h3>
        </CardHeader>
        <CardContent>
          {listQuery.isLoading ? (
            <p className="text-sm text-slate-500">Memuat riwayat laporan...</p>
          ) : reports.length === 0 ? (
            <p className="text-sm text-slate-500">Belum ada laporan yang dibuat untuk website ini.</p>
          ) : (
            <ul className="space-y-2">
              {reports.map((report) => {
                const covered = report.summary_snapshot?.categories_covered ?? 0
                const total = report.summary_snapshot?.categories_total ?? 10
                const openCount = report.summary_snapshot?.open_findings_total ?? 0
                const isComplete = Boolean(report.summary_snapshot?.can_claim_secure)
                return (
                  <li
                    key={report.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2.5"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <p className="truncate text-sm font-medium text-slate-900">
                        {report.title}
                      </p>
                      <p className="text-xs text-slate-500">
                        {report.format.toUpperCase()} · Skor: {report.score_snapshot ?? '-'} · OWASP {covered}/{total} · Open: {openCount} · {new Date(report.created_at).toLocaleString('id-ID')}
                      </p>
                      {!isComplete ? (
                        <p className="text-xs text-amber-800">
                          Cakupan belum penuh / masih ada temuan terbuka (tidak diklaim 100% aman).
                        </p>
                      ) : null}
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => void handleDownload(report)}
                    >
                      <Download className="mr-1.5 size-3.5" aria-hidden />
                      Unduh
                    </Button>
                  </li>
                )
              })}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
