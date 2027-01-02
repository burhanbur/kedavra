import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { ChevronDown, ChevronUp, PlusCircle } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import { OwaspCoverageGrid } from '@/features/assessments/components/owasp-coverage-grid'
import {
  useAssessmentDetail,
  useAssetAssessments,
  useAssetOwaspCoverage,
  useCreateAssessment,
  usePromoteAssessmentItem,
  useUpdateAssessment,
  useUpdateAssessmentItem,
} from '@/features/assessments/hooks/use-assessments'
import {
  ASSESSMENT_MODES,
  ASSESSMENT_MODE_LABELS,
  ITEM_STATUS_LABELS,
  OWASP_CHECK_STATUSES,
  type AssessmentMode,
  type OwaspCheckStatus,
} from '@/features/assessments/schemas/assessment.schema'
import { normalizeApiError } from '@/lib/api-error'

export function AssetAssessmentsPanel({ assetId }: { assetId: string }) {
  const listQuery = useAssetAssessments(assetId)
  const coverageQuery = useAssetOwaspCoverage(assetId)
  const createMutation = useCreateAssessment(assetId)

  const [selectedMode, setSelectedMode] = useState<AssessmentMode>('black_box')
  const [selectedId, setSelectedId] = useState<string>('')
  const [categoryFilter, setCategoryFilter] = useState<string>('')
  const [expandedId, setExpandedId] = useState<string>('')
  const [draftNotes, setDraftNotes] = useState<Record<string, string>>({})
  const [draftUrls, setDraftUrls] = useState<Record<string, string>>({})
  const [feedback, setFeedback] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const activeAssessmentId =
    selectedId || (listQuery.data?.[0]?.id ?? '')
  const detailQuery = useAssessmentDetail(activeAssessmentId)
  const updateAssessmentMutation = useUpdateAssessment(
    assetId,
    activeAssessmentId,
  )
  const updateItemMutation = useUpdateAssessmentItem(
    assetId,
    activeAssessmentId,
  )
  const promoteMutation = usePromoteAssessmentItem(assetId, activeAssessmentId)

  async function handleCreate() {
    setFeedback(null)
    setErrorMsg(null)
    try {
      const created = await createMutation.mutateAsync(selectedMode)
      setSelectedId(created.id)
      setFeedback('Checklist OWASP Top 10:2025 baru berhasil dibuat.')
    } catch (error) {
      setErrorMsg(normalizeApiError(error).message)
    }
  }

  async function handleItemStatus(itemId: string, status: OwaspCheckStatus) {
    setFeedback(null)
    setErrorMsg(null)
    try {
      await updateItemMutation.mutateAsync({
        itemId,
        status,
        notes: draftNotes[itemId],
        evidence_url: draftUrls[itemId],
      })
      setFeedback(
        `Status item diperbarui menjadi "${ITEM_STATUS_LABELS[status]}".`,
      )
    } catch (error) {
      setErrorMsg(normalizeApiError(error).message)
    }
  }

  async function handlePromote(itemId: string) {
    setFeedback(null)
    setErrorMsg(null)
    try {
      const res = await promoteMutation.mutateAsync(itemId)
      setFeedback(
        res.created
          ? 'Item gagal dipromosikan menjadi temuan Manual.'
          : 'Item sudah tertaut ke temuan Manual.',
      )
    } catch (error) {
      setErrorMsg(normalizeApiError(error).message)
    }
  }

  const coverage = detailQuery.data?.coverage ?? coverageQuery.data
  const items = (detailQuery.data?.items ?? []).filter((it) =>
    categoryFilter ? it.owasp_category === categoryFilter : true,
  )

  return (
    <div className="space-y-4">
      {coverage ? <OwaspCoverageGrid coverage={coverage} /> : null}

      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-950">
              Guided Checklist OWASP Top 10:2025
            </h2>
            <p className="text-xs text-slate-500">
              Verifikasi manual 17 kontrol penting yang tidak bisa dipastikan
              100% oleh scanner otomatis.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Pilih mode assessment"
              value={selectedMode}
              onChange={(e) => setSelectedMode(e.target.value as AssessmentMode)}
              className="h-9 rounded-lg border border-slate-300 bg-white px-2.5 text-sm text-slate-900"
            >
              {ASSESSMENT_MODES.map((m) => (
                <option key={m} value={m}>
                  {ASSESSMENT_MODE_LABELS[m]}
                </option>
              ))}
            </select>
            <Button
              type="button"
              size="sm"
              disabled={createMutation.isPending}
              onClick={() => void handleCreate()}
            >
              <PlusCircle className="size-4" aria-hidden />
              Buat Checklist Baru
            </Button>
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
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

          {(listQuery.data?.length ?? 0) === 0 ? (
            <p className="text-sm text-slate-500">
              Belum ada assessment OWASP untuk website ini. Klik &quot;Buat
              Checklist Baru&quot; untuk mulai verifikasi terpandu.
            </p>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Pilih sesi assessment"
                    value={activeAssessmentId}
                    onChange={(e) => setSelectedId(e.target.value)}
                    className="h-9 rounded-lg border border-slate-300 bg-white px-2.5 text-sm text-slate-900"
                  >
                    {(listQuery.data ?? []).map((a) => (
                      <option key={a.id} value={a.id}>
                        {ASSESSMENT_MODE_LABELS[a.mode]} · {a.pass_count}/
                        {a.total_items} lulus (
                        {new Date(a.created_at).toLocaleDateString('id-ID')})
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Filter kategori OWASP"
                    value={categoryFilter}
                    onChange={(e) => setCategoryFilter(e.target.value)}
                    className="h-9 rounded-lg border border-slate-300 bg-white px-2.5 text-sm text-slate-900"
                  >
                    <option value="">Semua Kategori OWASP</option>
                    {(coverage?.categories ?? []).map((c) => (
                      <option key={c.code} value={c.code}>
                        {c.code}
                      </option>
                    ))}
                  </select>
                </div>
                {detailQuery.data ? (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={updateAssessmentMutation.isPending}
                    onClick={() =>
                      void updateAssessmentMutation.mutateAsync({
                        status:
                          detailQuery.data.status === 'completed'
                            ? 'in_progress'
                            : 'completed',
                      })
                    }
                  >
                    {detailQuery.data.status === 'completed'
                      ? 'Buka Kembali Sesi'
                      : 'Tandai Sesi Selesai'}
                  </Button>
                ) : null}
              </div>

              {detailQuery.isLoading ? (
                <p className="text-sm text-slate-500">
                  Memuat item checklist...
                </p>
              ) : (
                <div className="space-y-3">
                  {items.map((item) => {
                    const isOpen = expandedId === item.id
                    const notesVal = draftNotes[item.id] ?? item.notes ?? ''
                    const urlVal = draftUrls[item.id] ?? item.evidence_url ?? ''
                    return (
                      <div
                        key={item.id}
                        className="rounded-lg border border-slate-200 bg-white p-3"
                      >
                        <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs font-semibold text-slate-800">
                                {item.item_code}
                              </span>
                              <span className="rounded bg-indigo-50 px-1.5 py-0.5 text-xs font-medium text-indigo-700">
                                {item.owasp_category}
                              </span>
                              <span className="text-sm font-semibold text-slate-900">
                                {item.title}
                              </span>
                            </div>
                            <p className="text-sm text-slate-700">
                              {item.question_plain}
                            </p>
                          </div>

                          <div className="flex shrink-0 items-center gap-2">
                            <select
                              aria-label={`Status ${item.item_code}`}
                              value={item.status}
                              onChange={(e) =>
                                void handleItemStatus(
                                  item.id,
                                  e.target.value as OwaspCheckStatus,
                                )
                              }
                              className="h-9 rounded-lg border border-slate-300 bg-white px-2 text-xs font-medium text-slate-900"
                            >
                              {OWASP_CHECK_STATUSES.map((s) => (
                                <option key={s} value={s}>
                                  {ITEM_STATUS_LABELS[s]}
                                </option>
                              ))}
                            </select>
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              onClick={() =>
                                setExpandedId(isOpen ? '' : item.id)
                              }
                            >
                              {isOpen ? (
                                <ChevronUp className="size-4" aria-hidden />
                              ) : (
                                <ChevronDown className="size-4" aria-hidden />
                              )}
                              Panduan
                            </Button>
                          </div>
                        </div>

                        {isOpen ? (
                          <div className="mt-3 space-y-3 border-t border-slate-100 pt-3">
                            <div className="grid gap-3 md:grid-cols-2">
                              <div className="rounded-md bg-sky-50 p-2.5 text-xs text-sky-900">
                                <p className="font-semibold">Cara Cek Manual</p>
                                <p className="mt-1">{item.how_to_verify}</p>
                              </div>
                              <div className="rounded-md bg-emerald-50 p-2.5 text-xs text-emerald-900">
                                <p className="font-semibold">Saran Perbaikan</p>
                                <p className="mt-1">{item.remediation_hint}</p>
                              </div>
                            </div>
                            <div className="grid gap-2 md:grid-cols-2">
                              <input
                                type="text"
                                placeholder="Catatan pemeriksaan (opsional)"
                                value={notesVal}
                                onChange={(e) =>
                                  setDraftNotes((prev) => ({
                                    ...prev,
                                    [item.id]: e.target.value,
                                  }))
                                }
                                className="h-9 rounded-lg border border-slate-300 px-3 text-xs text-slate-900"
                              />
                              <input
                                type="url"
                                placeholder="URL bukti https://... (opsional)"
                                value={urlVal}
                                onChange={(e) =>
                                  setDraftUrls((prev) => ({
                                    ...prev,
                                    [item.id]: e.target.value,
                                  }))
                                }
                                className="h-9 rounded-lg border border-slate-300 px-3 text-xs text-slate-900"
                              />
                            </div>
                            <div className="flex flex-wrap gap-2">
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                disabled={updateItemMutation.isPending}
                                onClick={() =>
                                  void handleItemStatus(item.id, item.status)
                                }
                              >
                                Simpan Catatan
                              </Button>
                            </div>
                          </div>
                        ) : null}

                        {item.status === 'fail' ? (
                          <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-rose-100 pt-2.5">
                            {item.linked_finding_id ? (
                              <Link
                                to="/findings/$findingId"
                                params={{ findingId: item.linked_finding_id }}
                                className="text-xs font-medium text-indigo-600 hover:underline"
                              >
                                Lihat Temuan Manual Tertaut →
                              </Link>
                            ) : (
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                disabled={promoteMutation.isPending}
                                onClick={() => void handlePromote(item.id)}
                              >
                                Promosikan ke Temuan (Manual)
                              </Button>
                            )}
                          </div>
                        ) : null}
                      </div>
                    )
                  })}
                </div>
              )}
            </>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
