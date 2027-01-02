import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Copy, ShieldCheck, Wrench } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  configAuditApi,
  type ConfigAuditInputType,
  type ConfigAuditResponse,
} from '@/features/whitebox/api/config-audit-api'
import {
  SAFE_ENV_EXPORT_COMMAND,
  isForbiddenConfigFilename,
  redactEnvClientSide,
} from '@/features/whitebox/lib/env-redactor'
import { normalizeApiError } from '@/lib/api-error'

interface WhiteboxConfigWizardProps {
  assetId: string
  appStack: string
  proxyType: string
}

export function WhiteboxConfigWizard({
  assetId,
  appStack,
  proxyType,
}: WhiteboxConfigWizardProps) {
  const queryClient = useQueryClient()
  const [inputType, setInputType] = useState<ConfigAuditInputType>('env_redacted')
  const [filename, setFilename] = useState('.env')
  const [rawContent, setRawContent] = useState('')
  const [persistFindings, setPersistFindings] = useState(true)
  const [result, setResult] = useState<ConfigAuditResponse | null>(null)
  const [feedback, setFeedback] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const playbookQuery = useQuery({
    queryKey: ['assets', assetId, 'whitebox', 'playbook'],
    queryFn: () => configAuditApi.getPlaybook(assetId),
    enabled: Boolean(assetId),
  })

  const auditMutation = useMutation({
    mutationFn: () => {
      const prepared =
        inputType === 'env_redacted'
          ? redactEnvClientSide(rawContent).redacted
          : rawContent
      return configAuditApi.runAudit(assetId, {
        input_type: inputType,
        ...(filename.trim() ? { filename: filename.trim() } : {}),
        content: prepared,
        is_client_redacted: inputType === 'env_redacted',
        persist_findings: persistFindings,
      })
    },
    onSuccess: (res) => {
      setResult(res)
      setFeedback(
        `Audit selesai: ${res.findings_count} temuan ditemukan tanpa menyimpan secret mentah.`,
      )
      if (res.persisted_count > 0) {
        void queryClient.invalidateQueries({ queryKey: ['findings'] })
      }
    },
    onError: (err) => setErrorMsg(normalizeApiError(err).message),
  })

  function handleRun() {
    setFeedback(null)
    setErrorMsg(null)
    if (isForbiddenConfigFilename(filename)) {
      setErrorMsg(
        'File sensitif (.pem, .key, .pfx, .p12, .sql) ditolak keras.',
      )
      return
    }
    if (!rawContent.trim()) {
      setErrorMsg('Tempelkan isi konfigurasi terlebih dahulu.')
      return
    }
    auditMutation.mutate()
  }

  function handleCopyCommand() {
    void navigator.clipboard?.writeText(SAFE_ENV_EXPORT_COMMAND)
    setFeedback('Perintah export .env redacted disalin ke clipboard.')
  }

  const previewRedacted =
    inputType === 'env_redacted' && rawContent.trim()
      ? redactEnvClientSide(rawContent)
      : null
  const playbookItems = result?.playbook.items ?? playbookQuery.data?.items ?? []

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row items-center gap-2">
          <ShieldCheck className="size-5 text-emerald-600" aria-hidden />
          <div>
            <h2 className="text-base font-semibold text-slate-950">
              White-Box Safe Config &amp; Gateway Auditor
            </h2>
            <p className="text-xs text-slate-500">
              Stack: <strong>{appStack}</strong> · Proxy/Gateway:{' '}
              <strong>{proxyType}</strong>. Nilai rahasia <code>.env</code>{' '}
              dihapus otomatis di browser sebelum dikirim ke server.
            </p>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {inputType === 'env_redacted' ? (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-xs font-medium text-slate-700">
                  Perintah aman untuk mengekspor <code>.env</code> tanpa nilai
                  rahasia:
                </p>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={handleCopyCommand}
                >
                  <Copy className="mr-1.5 size-3.5" aria-hidden />
                  Salin Command
                </Button>
              </div>
              <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all font-mono text-[11px] text-slate-800">
                {SAFE_ENV_EXPORT_COMMAND}
              </pre>
            </div>
          ) : null}

          <div className="grid gap-3 md:grid-cols-2">
            <div className="space-y-1">
              <label
                htmlFor="wb-input-type"
                className="block text-sm font-medium text-slate-700"
              >
                Jenis Konfigurasi
              </label>
              <select
                id="wb-input-type"
                value={inputType}
                onChange={(e) => {
                  const next = e.target.value as ConfigAuditInputType
                  setInputType(next)
                  setFilename(
                    next === 'env_redacted'
                      ? '.env'
                      : next === 'proxy_config'
                        ? 'haproxy.cfg'
                        : 'nginx.conf',
                  )
                }}
                className="h-10 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none"
              >
                <option value="env_redacted">.env Redacted (Laravel/CI3/Express/Go)</option>
                <option value="server_config">Config Web Server (Nginx / Apache2)</option>
                <option value="proxy_config">Config Gateway / Load Balancer (HAProxy)</option>
              </select>
            </div>
            <div className="space-y-1">
              <label
                htmlFor="wb-filename"
                className="block text-sm font-medium text-slate-700"
              >
                Nama File (opsional)
              </label>
              <input
                id="wb-filename"
                type="text"
                value={filename}
                onChange={(e) => setFilename(e.target.value)}
                className="h-10 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label
              htmlFor="wb-content"
              className="block text-sm font-medium text-slate-700"
            >
              Isi Konfigurasi
            </label>
            <textarea
              id="wb-content"
              rows={7}
              value={rawContent}
              onChange={(e) => setRawContent(e.target.value)}
              placeholder={
                inputType === 'env_redacted'
                  ? 'APP_ENV=production\nAPP_DEBUG=false\nDB_PASSWORD=[REDACTED]'
                  : 'Tempelkan potongan nginx.conf / vhost Apache2 / haproxy.cfg...'
              }
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-indigo-500 focus:outline-none"
            />
            {previewRedacted && previewRedacted.redactedCount > 0 ? (
              <p className="text-xs text-amber-800">
                Browser mendeteksi &amp; akan meredaksi{' '}
                <strong>{previewRedacted.redactedCount}</strong> nilai sensitif
                sebelum dikirim.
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
            Simpan temuan ke daftar Temuan website (mode white_box)
          </label>

          <Button
            type="button"
            onClick={handleRun}
            disabled={auditMutation.isPending}
          >
            {auditMutation.isPending ? 'Menganalisis...' : 'Jalankan Audit Aman'}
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
              Hasil Audit ({result.findings_count} temuan)
            </h3>
          </CardHeader>
          <CardContent className="space-y-2">
            {result.findings.length === 0 ? (
              <p className="text-sm text-emerald-700">
                Tidak ada masalah konfigurasi terdeteksi pada potongan ini.
              </p>
            ) : (
              result.findings.map((f) => (
                <div
                  key={f.rule_code}
                  className="rounded-lg border border-slate-200 bg-slate-50 p-3"
                >
                  <p className="text-sm font-medium text-slate-900">
                    [{f.severity.toUpperCase()}] {f.title} ({f.owasp_category})
                  </p>
                  <p className="mt-1 text-xs text-slate-700">{f.summary_plain}</p>
                  <p className="mt-1 text-xs text-emerald-800">
                    Saran: {f.remediation_steps}
                  </p>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader className="flex flex-row items-center gap-2">
          <Wrench className="size-5 text-indigo-600" aria-hidden />
          <h3 className="text-base font-semibold text-slate-950">
            Playbook Hardening ({appStack} / {proxyType})
          </h3>
        </CardHeader>
        <CardContent className="space-y-2">
          {playbookItems.length === 0 ? (
            <p className="text-sm text-slate-500">
              Tidak ada playbook spesifik tambahan untuk kombinasi stack ini.
            </p>
          ) : (
            playbookItems.map((item) => (
              <div
                key={item.title}
                className="rounded-lg border border-indigo-100 bg-indigo-50 p-3"
              >
                <p className="text-sm font-medium text-indigo-950">
                  {item.title} ({item.owasp_category})
                </p>
                <p className="mt-1 text-xs text-indigo-900">
                  Risiko: {item.risk}
                </p>
                <p className="mt-1 text-xs text-indigo-800">
                  Langkah: {item.action}
                </p>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  )
}
