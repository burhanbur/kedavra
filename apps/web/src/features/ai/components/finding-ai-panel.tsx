import { useState } from 'react'
import { Sparkles } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  useFindingAIAnalyses,
  useRequestFindingAIAnalysis,
} from '@/features/ai/hooks/use-ai'
import {
  AI_KIND_LABELS,
  AI_STATUS_LABELS,
  AI_VERDICT_LABELS,
  type AIAnalysisStatus,
} from '@/features/ai/schemas/ai.schema'
import type { RequestableAIKind } from '@/features/ai/api/ai-api'
import { normalizeApiError } from '@/lib/api-error'

function statusBadgeClass(status: AIAnalysisStatus): string {
  switch (status) {
    case 'completed':
      return 'bg-emerald-50 text-emerald-700 border-emerald-200'
    case 'queued':
    case 'running':
      return 'bg-sky-50 text-sky-700 border-sky-200'
    case 'skipped':
      return 'bg-amber-50 text-amber-800 border-amber-200'
    case 'failed':
      return 'bg-rose-50 text-rose-700 border-rose-200'
  }
}

interface FindingAIPanelProps {
  findingId: string
  category: string
}

export function FindingAIPanel({ findingId, category }: FindingAIPanelProps) {
  const query = useFindingAIAnalyses(findingId)
  const requestMutation = useRequestFindingAIAnalysis(findingId)
  const [feedback, setFeedback] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  async function handleRequest(kind: RequestableAIKind) {
    setFeedback(null)
    setErrorMsg(null)
    try {
      const result = await requestMutation.mutateAsync(kind)
      if (result.status === 'skipped') {
        setFeedback(
          'AI lokal (Ollama) sedang nonaktif di server, sehingga anotasi dilewati tanpa mengganggu hasil scan.',
        )
      } else {
        setFeedback('Permintaan analisis AI berhasil dimasukkan ke antrean.')
      }
    } catch (error) {
      setErrorMsg(normalizeApiError(error).message)
    }
  }

  const showJudolButton =
    category === 'judol' || category === 'cloaking' || category === 'redirect'
  const items = query.data ?? []

  return (
    <Card>
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Sparkles className="size-4 text-indigo-600" aria-hidden />
            <h2 className="text-base font-semibold text-slate-950">
              Anotasi AI Lokal (Opsional)
            </h2>
          </div>
          <p className="text-xs text-slate-500">
            Dibantu Ollama lokal (read-only). AI tidak pernah mengubah status
            temuan atau menjalankan scan. Semua output ditampilkan sebagai teks
            aman.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={requestMutation.isPending}
            onClick={() => void handleRequest('finding_explain')}
          >
            Minta Penjelasan AI
          </Button>
          {showJudolButton ? (
            <Button
              type="button"
              variant="outline"
            size="sm"
              disabled={requestMutation.isPending}
              onClick={() => void handleRequest('judol_second_opinion')}
            >
              Second-Opinion Judol AI
            </Button>
          ) : null}
        </div>
      </CardHeader>

      <CardContent className="space-y-3">
        {feedback ? (
          <p
            className="rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-2 text-sm text-indigo-800"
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

        {query.isLoading ? (
          <p className="text-sm text-slate-500">Memuat riwayat analisis AI...</p>
        ) : query.isError ? (
          <p className="text-sm text-rose-600" role="alert">
            Gagal memuat anotasi AI.
          </p>
        ) : items.length === 0 ? (
          <p className="text-sm text-slate-500">
            Belum ada anotasi AI untuk temuan ini. Fitur ini opsional; hasil
            scan deterministik tetap berlaku penuh.
          </p>
        ) : (
          <div className="space-y-3">
            {items.map((item) => (
              <div
                key={item.id}
                className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-slate-900">
                      {AI_KIND_LABELS[item.kind]}
                    </span>
                    <span
                      className={`rounded-md border px-2 py-0.5 text-xs font-medium ${statusBadgeClass(item.status)}`}
                    >
                      {AI_STATUS_LABELS[item.status]}
                    </span>
                    {item.verdict ? (
                      <span className="rounded-md bg-slate-200 px-2 py-0.5 text-xs font-medium text-slate-800">
                        {AI_VERDICT_LABELS[item.verdict] ?? item.verdict}
                      </span>
                    ) : null}
                    {typeof item.confidence === 'number' ? (
                      <span className="text-xs text-slate-600">
                        Keyakinan: {Math.round(item.confidence * 100)}%
                      </span>
                    ) : null}
                  </div>
                  <span className="text-xs text-slate-500">
                    {item.model_name} ·{' '}
                    {new Date(item.created_at).toLocaleString('id-ID')}
                  </span>
                </div>

                {item.summary_plain ? (
                  <p className="whitespace-pre-wrap text-sm text-slate-800">
                    {item.summary_plain}
                  </p>
                ) : null}

                {item.remediation_suggestion ? (
                  <div className="rounded-md border border-emerald-200 bg-emerald-50 p-2.5">
                    <p className="text-xs font-semibold text-emerald-900">
                      Saran Perbaikan (Perlu Verifikasi Manual)
                    </p>
                    <p className="mt-1 whitespace-pre-wrap text-xs text-emerald-800">
                      {item.remediation_suggestion}
                    </p>
                  </div>
                ) : null}

                {item.error_message ? (
                  <p className="text-xs text-slate-600">{item.error_message}</p>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
