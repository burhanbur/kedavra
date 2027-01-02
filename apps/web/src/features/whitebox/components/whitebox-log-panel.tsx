import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Activity } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  logAuditApi,
  type LogAuditResponse,
  type LogInputType,
} from '@/features/whitebox/api/log-audit-api'
import { redactLogClientSide } from '@/features/whitebox/lib/log-redactor'
import { normalizeApiError } from '@/lib/api-error'

interface WhiteboxLogPanelProps {
  assetId: string
}

export function WhiteboxLogPanel({ assetId }: WhiteboxLogPanelProps) {
  const queryClient = useQueryClient()
  const [inputType, setInputType] = useState<LogInputType>('access_log')
  const [rawLog, setRawLog] = useState('')
  const [persistFindings, setPersistFindings] = useState(true)
  const [result, setResult] = useState<LogAuditResponse | null>(null)
  const [feedback, setFeedback] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const analyzeMutation = useMutation({
    mutationFn: () => {
      const { redacted } = redactLogClientSide(rawLog)
      return logAuditApi.analyze(assetId, {
        input_type: inputType,
        filename: inputType === 'access_log' ? 'access.log' : 'app.log',
        content: redacted,
        is_client_redacted: true,
        persist_findings: persistFindings,
      })
    },
    onSuccess: (res) => {
      setResult(res)
      if (res.status === 'failed') {
        setErrorMsg(res.error_message ?? 'Analisis log gagal diproses.')
      } else {
        setFeedback(
          `Analisis selesai (${res.analysis.total_lines} baris, ${res.analysis.anomalies.length} anomali). Log mentah tidak disimpan.`,
        )
      }
      if (res.persisted_count > 0) {
        void queryClient.invalidateQueries({ queryKey: ['findings'] })
      }
    },
    onError: (err) => setErrorMsg(normalizeApiError(err).message),
  })

  function handleAnalyze() {
    setFeedback(null)
    setErrorMsg(null)
    if (!rawLog.trim()) {
      setErrorMsg('Tempelkan potongan log terlebih dahulu.')
      return
    }
    analyzeMutation.mutate()
  }

  const preview = rawLog.trim() ? redactLogClientSide(rawLog) : null

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row items-center gap-2">
          <Activity className="size-5 text-rose-600" aria-hidden />
          <div>
            <h2 className="text-base font-semibold text-slate-950">
              Log Anomaly &amp; Webshell Hunting
            </h2>
            <p className="text-xs text-slate-500">
              Token Bearer, cookie, query password, dan email dihapus otomatis di browser sebelum dikirim. Log mentah tidak pernah disimpan di server.
            </p>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="space-y-1">
            <label htmlFor="wb-log-type" className="block text-sm font-medium text-slate-700">
              Jenis Log
            </label>
            <select
              id="wb-log-type"
              value={inputType}
              onChange={(e) => setInputType(e.target.value as LogInputType)}
              className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm"
            >
              <option value="access_log">Access Log (Nginx / Apache2 / HAProxy)</option>
              <option value="app_log">App Log (Laravel / CI3 / Express)</option>
            </select>
          </div>
          <div className="space-y-1">
            <label htmlFor="wb-log-content" className="block text-sm font-medium text-slate-700">
              Potongan Log
            </label>
            <textarea
              id="wb-log-content"
              rows={7}
              value={rawLog}
              onChange={(e) => setRawLog(e.target.value)}
              placeholder='Tempelkan potongan access log / app log (maks 5 MB)...'
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs"
            />
            {preview && preview.redactedCount > 0 ? (
              <p className="text-xs text-amber-800">
                Browser akan meredaksi <strong>{preview.redactedCount}</strong> token/cookie/PII sebelum dikirim.
              </p>
            ) : null}
          </div>
          <label className="flex items-center gap-2 text-sm text-slate-700">
            <input
              type="checkbox"
              checked={persistFindings}
              onChange={(e) => setPersistFindings(e.target.checked)}
              className="rounded border-slate-300"
            />
            Simpan anomali ke daftar Temuan website (mode white_box)
          </label>
          <Button type="button" onClick={handleAnalyze} disabled={analyzeMutation.isPending}>
            {analyzeMutation.isPending ? 'Menganalisis...' : 'Analisis Log'}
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

      {result ? (
        <Card>
          <CardHeader>
            <h3 className="text-base font-semibold text-slate-950">
              Ringkasan Analisis Log ({result.analysis.anomalies.length} anomali)
            </h3>
            <p className="text-xs text-slate-500">
              Baris: {result.analysis.total_lines} · IP Unik: {result.analysis.unique_ips} · 404: {result.analysis.status_404_count} · 5xx: {result.analysis.status_500_count} · Hit Mencurigakan: {result.analysis.suspicious_hits}
            </p>
          </CardHeader>
          <CardContent className="space-y-2">
            {result.analysis.anomalies.length === 0 ? (
              <p className="text-sm text-emerald-700">Tidak ada pola serangan atau anomali terdeteksi.</p>
            ) : (
              result.analysis.anomalies.map((a) => (
                <div key={a.rule_code} className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                  <p className="text-sm font-medium text-slate-900">
                    [{a.severity.toUpperCase()}] {a.title} ({a.count}x · {a.owasp_category})
                  </p>
                  <p className="mt-1 text-xs text-slate-700">{a.summary_plain}</p>
                  <p className="mt-1 text-xs text-emerald-800">Saran: {a.remediation_steps}</p>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      ) : null}
    </div>
  )
}
