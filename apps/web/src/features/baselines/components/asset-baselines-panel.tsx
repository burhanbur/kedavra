import { useState, type FormEvent } from 'react'
import { Check, Plus } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import {
  useApproveBaseline,
  useAssetBaselines,
  useCreateBaseline,
} from '@/features/baselines/hooks/use-baselines'
import { createBaselineSchema } from '@/features/baselines/schemas/baseline.schema'
import { normalizeApiError } from '@/lib/api-error'

export function AssetBaselinesPanel({ assetId }: { readonly assetId: string }) {
  const query = useAssetBaselines(assetId)
  const createMutation = useCreateBaseline(assetId)
  const approveMutation = useApproveBaseline(assetId)

  const [showForm, setShowForm] = useState(false)
  const [pagePath, setPagePath] = useState('/')
  const [contentHash, setContentHash] = useState('')
  const [title, setTitle] = useState('')
  const [domainsRaw, setDomainsRaw] = useState('')
  const [scriptsRaw, setScriptsRaw] = useState('')
  const [outboundCount, setOutboundCount] = useState('0')
  const [approveNow, setApproveNow] = useState(true)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    setErrorMsg(null)
    const parsed = createBaselineSchema.safeParse({
      page_path: pagePath,
      content_hash: contentHash,
      title: title || undefined,
      external_domains_raw: domainsRaw,
      script_sources_raw: scriptsRaw,
      outbound_link_count: Number.parseInt(outboundCount || '0', 10),
      approve: approveNow,
    })
    if (!parsed.success) {
      setErrorMsg(
        parsed.error.issues[0]?.message ?? 'Input baseline tidak valid.',
      )
      return
    }
    const splitCSV = (raw: string) =>
      raw
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s.length > 0)

    try {
      await createMutation.mutateAsync({
        page_path: parsed.data.page_path || '/',
        content_hash: parsed.data.content_hash,
        title: parsed.data.title,
        external_domains: splitCSV(domainsRaw),
        script_sources: splitCSV(scriptsRaw),
        outbound_link_count: parsed.data.outbound_link_count,
        approve: parsed.data.approve,
      })
      setShowForm(false)
      setContentHash('')
      setTitle('')
      setDomainsRaw('')
      setScriptsRaw('')
      setOutboundCount('0')
    } catch (error) {
      setErrorMsg(normalizeApiError(error).message)
    }
  }

  async function handleApprove(baselineId: string) {
    setErrorMsg(null)
    try {
      await approveMutation.mutateAsync(baselineId)
    } catch (error) {
      setErrorMsg(normalizeApiError(error).message)
    }
  }

  const items = query.data?.items ?? []

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-950">
              Baseline Halaman (Anti-Defacement)
            </h2>
            <p className="text-sm text-slate-600">
              Simpan dan setujui snapshot referensi halaman resmi untuk
              mendeteksi perubahan mendadak atau sisipan script judol.
            </p>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setShowForm((v) => !v)}
          >
            <Plus className="mr-1.5 size-4" aria-hidden />
            {showForm ? 'Tutup Form' : 'Tambah Baseline'}
          </Button>
        </CardHeader>
        <CardContent className="space-y-4">
          {errorMsg ? (
            <p
              className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700"
              role="alert"
            >
              {errorMsg}
            </p>
          ) : null}

          {showForm ? (
            <form
              onSubmit={(e) => void handleSubmit(e)}
              className="grid gap-3 rounded-lg border border-slate-200 bg-slate-50 p-4 sm:grid-cols-2"
            >
              <div className="space-y-1">
                <label
                  htmlFor="bl-path"
                  className="text-xs font-medium text-slate-700"
                >
                  Path Halaman
                </label>
                <Input
                  id="bl-path"
                  value={pagePath}
                  onChange={(e) => setPagePath(e.target.value)}
                  placeholder="/"
                />
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="bl-hash"
                  className="text-xs font-medium text-slate-700"
                >
                  Content Hash (SHA-256 hex 64 karakter)
                </label>
                <Input
                  id="bl-hash"
                  value={contentHash}
                  onChange={(e) => setContentHash(e.target.value)}
                  placeholder="64 karakter hex..."
                  required
                />
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="bl-title"
                  className="text-xs font-medium text-slate-700"
                >
                  Judul Halaman (opsional)
                </label>
                <Input
                  id="bl-title"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="Beranda Resmi"
                />
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="bl-outbound"
                  className="text-xs font-medium text-slate-700"
                >
                  Jumlah Outbound Link
                </label>
                <Input
                  id="bl-outbound"
                  type="number"
                  min={0}
                  value={outboundCount}
                  onChange={(e) => setOutboundCount(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="bl-domains"
                  className="text-xs font-medium text-slate-700"
                >
                  Domain Eksternal Resmi (pisah koma)
                </label>
                <Input
                  id="bl-domains"
                  value={domainsRaw}
                  onChange={(e) => setDomainsRaw(e.target.value)}
                  placeholder="cdn.example.invalid"
                />
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="bl-scripts"
                  className="text-xs font-medium text-slate-700"
                >
                  Origin Script Resmi (pisah koma)
                </label>
                <Input
                  id="bl-scripts"
                  value={scriptsRaw}
                  onChange={(e) => setScriptsRaw(e.target.value)}
                  placeholder="https://cdn.example.invalid"
                />
              </div>
              <label className="flex items-center gap-2 text-sm text-slate-700 sm:col-span-2">
                <input
                  type="checkbox"
                  checked={approveNow}
                  onChange={(e) => setApproveNow(e.target.checked)}
                />
                Langsung setujui baseline ini sebagai acuan aktif
              </label>
              <div className="sm:col-span-2">
                <Button
                  type="submit"
                  size="sm"
                  disabled={createMutation.isPending}
                >
                  {createMutation.isPending
                    ? 'Menyimpan...'
                    : 'Simpan Baseline'}
                </Button>
              </div>
            </form>
          ) : null}

          {query.isLoading ? (
            <p className="text-sm text-slate-500">Memuat riwayat baseline...</p>
          ) : items.length === 0 ? (
            <p className="text-sm text-slate-500">
              Belum ada baseline yang disimpan untuk website ini.
            </p>
          ) : (
            <div className="space-y-3">
              {items.map((item) => (
                <div
                  key={item.id}
                  className="flex flex-col gap-3 rounded-lg border border-slate-200 bg-white p-4 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="space-y-1 text-sm">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-slate-900">
                        {item.page_path}
                      </span>
                      {item.is_approved ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-xs font-medium text-emerald-700">
                          <Check className="size-3" aria-hidden />
                          Disetujui
                        </span>
                      ) : (
                        <span className="inline-flex items-center rounded-full border border-slate-200 bg-slate-100 px-2 py-0.5 text-xs text-slate-600">
                          Draft
                        </span>
                      )}
                    </div>
                    <p className="font-mono text-xs text-slate-500">
                      Hash: {item.content_hash.slice(0, 16)}... · Outbound link:{' '}
                      {item.outbound_link_count}
                    </p>
                    {item.external_domains.length > 0 ? (
                      <p className="text-xs text-slate-600">
                        Domain: {item.external_domains.join(', ')}
                      </p>
                    ) : null}
                  </div>
                  {!item.is_approved ? (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => void handleApprove(item.id)}
                      disabled={approveMutation.isPending}
                    >
                      Setujui
                    </Button>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
