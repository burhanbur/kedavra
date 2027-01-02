import { useState } from 'react'
import { Link, useNavigate, useParams } from '@tanstack/react-router'
import { ArrowLeft, Pencil, Trash2 } from 'lucide-react'
import { AppShell } from '@/components/layout/app-shell'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  APP_STACK_OPTIONS,
  CRITICALITY_OPTIONS,
  CriticalityBadge,
  ENVIRONMENT_OPTIONS,
  HealthScoreBadge,
  PROXY_TYPE_OPTIONS,
  VerificationBadge,
  VerificationWizard,
  getOptionLabel,
  useAsset,
  useDeleteAsset,
} from '@/features/assets'
import { AssetAssessmentsPanel } from '@/features/assessments/components/asset-assessments-panel'
import { AssetTechnologiesCard } from '@/features/assets/components/asset-technologies-card'
import { AssetBaselinesPanel } from '@/features/baselines/components/asset-baselines-panel'
import { GreyboxProfilesPanel } from '@/features/greybox/components/greybox-profiles-panel'
import { AssetDependenciesPanel } from '@/features/dependencies/components/asset-dependencies-panel'
import { WhiteboxConfigWizard } from '@/features/whitebox/components/whitebox-config-wizard'
import { WhiteboxLogPanel } from '@/features/whitebox/components/whitebox-log-panel'
import { WhiteboxSourcePanel } from '@/features/whitebox/components/whitebox-source-panel'
import { AssetReportsPanel } from '@/features/reports/components/asset-reports-panel'
import {
  FindingStatusBadge,
  ModeBadge,
  SeverityBadge,
  SourceBadge,
} from '@/features/findings/components/finding-badges'
import { useFindings } from '@/features/findings/hooks/use-findings'
import { AssetScansPanel } from '@/features/scans/components/asset-scans-panel'
import { AssetSchedulesPanel } from '@/features/schedules/components/asset-schedules-panel'
import { cn } from '@/lib/utils'

type AssetTab = 'overview' | 'scans' | 'schedules' | 'baselines' | 'checklist' | 'greybox' | 'dependencies' | 'whitebox' | 'source-sast' | 'log-hunting' | 'reports' | 'findings'

export function AssetDetailPage() {
  const navigate = useNavigate()
  const { assetId = '' } = useParams({ strict: false })
  const [activeTab, setActiveTab] = useState<AssetTab>('overview')
  const query = useAsset(assetId)
  const findingsQuery = useFindings({ asset_id: assetId, page: 1, per_page: 50 })
  const deleteMutation = useDeleteAsset()

  async function handleDelete() {
    const asset = query.data
    if (!asset) return
    if (!window.confirm(`Hapus website "${asset.name}" (${asset.hostname})?`)) {
      return
    }
    await deleteMutation.mutateAsync(asset.id)
    await navigate({ to: '/assets' })
  }

  const tabs: Array<{ id: AssetTab; label: string }> = [
    { id: 'overview', label: 'Ringkasan & Verifikasi' },
    { id: 'scans', label: 'Scan Keamanan' },
    { id: 'schedules', label: 'Jadwal' },
    { id: 'baselines', label: 'Baseline Halaman' },
    { id: 'checklist', label: 'Checklist OWASP' },
    { id: 'greybox', label: 'Auth Grey-Box' },
    { id: 'dependencies', label: 'Dependency (A03)' },
    { id: 'whitebox', label: 'White-Box Config' },
    { id: 'source-sast', label: 'Source SAST' },
    { id: 'log-hunting', label: 'Log Hunting' },
    { id: 'reports', label: 'Laporan' },
    {
      id: 'findings',
      label: `Temuan (${findingsQuery.data?.meta.total ?? 0})`,
    },
  ]

  return (
    <AppShell onLogout={() => void navigate({ to: '/login', replace: true })}>
      <div className="space-y-6">
        <Link
          className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-600 hover:text-indigo-600"
          to="/assets"
        >
          <ArrowLeft className="size-4" aria-hidden />
          Kembali ke Daftar Website
        </Link>

        {query.isLoading ? (
          <Card>
            <CardContent className="py-10 text-center text-sm text-slate-500">
              Memuat detail website...
            </CardContent>
          </Card>
        ) : query.isError || !query.data ? (
          <Card>
            <CardContent
              className="py-10 text-center text-sm text-rose-600"
              role="alert"
            >
              Website tidak ditemukan atau gagal dimuat.
            </CardContent>
          </Card>
        ) : (
          <>
            <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h1 className="text-2xl font-bold tracking-tight text-slate-950">
                    {query.data.name}
                  </h1>
                  <VerificationBadge status={query.data.verification_status} />
                </div>
                <p className="mt-1 text-sm text-slate-600">
                  {query.data.base_url}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <Button asChild variant="outline" size="sm">
                  <Link
                    to="/assets/$assetId/edit"
                    params={{ assetId: query.data.id }}
                  >
                    <Pencil className="mr-1.5 size-4" aria-hidden />
                    Ubah
                  </Link>
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void handleDelete()}
                  disabled={deleteMutation.isPending}
                >
                  <Trash2 className="mr-1.5 size-4" aria-hidden />
                  Hapus
                </Button>
              </div>
            </div>

            <div
              className="flex flex-wrap gap-2 border-b border-slate-200"
              role="tablist"
              aria-label="Bagian detail website"
            >
              {tabs.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === tab.id}
                  onClick={() => setActiveTab(tab.id)}
                  className={cn(
                    '-mb-px border-b-2 px-4 py-2.5 text-sm font-medium transition-colors',
                    activeTab === tab.id
                      ? 'border-indigo-600 text-indigo-600'
                      : 'border-transparent text-slate-600 hover:text-slate-900',
                  )}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {activeTab === 'overview' ? (
              <div className="space-y-6">
                <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                  <Card>
                    <CardContent className="space-y-1 py-4">
                      <p className="text-xs font-medium text-slate-500">
                        Skor Kesehatan
                      </p>
                      <HealthScoreBadge score={query.data.health_score} />
                    </CardContent>
                  </Card>
                  <Card>
                    <CardContent className="space-y-1 py-4">
                      <p className="text-xs font-medium text-slate-500">
                        Kepentingan
                      </p>
                      <CriticalityBadge level={query.data.criticality} />
                    </CardContent>
                  </Card>
                  <Card>
                    <CardContent className="space-y-1 py-4">
                      <p className="text-xs font-medium text-slate-500">
                        Environment
                      </p>
                      <p className="text-sm font-semibold text-slate-900">
                        {getOptionLabel(
                          ENVIRONMENT_OPTIONS,
                          query.data.environment,
                        )}
                      </p>
                    </CardContent>
                  </Card>
                  <Card>
                    <CardContent className="space-y-1 py-4">
                      <p className="text-xs font-medium text-slate-500">
                        Stack &amp; Proxy
                      </p>
                      <p className="text-sm font-semibold text-slate-900">
                        {getOptionLabel(APP_STACK_OPTIONS, query.data.app_stack)}
                      </p>
                      <p className="text-xs text-slate-500">
                        {getOptionLabel(
                          PROXY_TYPE_OPTIONS,
                          query.data.proxy_type,
                        )}
                      </p>
                    </CardContent>
                  </Card>
                </div>

                <VerificationWizard asset={query.data} />

                <Card>
                  <CardHeader>
                    <h2 className="text-base font-semibold text-slate-950">
                      Informasi Tambahan
                    </h2>
                  </CardHeader>
                  <CardContent className="space-y-4 text-sm">
                    <div>
                      <p className="font-medium text-slate-700">Hostname</p>
                      <p className="text-slate-600">{query.data.hostname}</p>
                    </div>
                    <div>
                      <p className="font-medium text-slate-700">Tag</p>
                      {query.data.tags.length === 0 ? (
                        <p className="text-slate-500">Tidak ada tag.</p>
                      ) : (
                        <div className="mt-1 flex flex-wrap gap-1.5">
                          {query.data.tags.map((tag) => (
                            <span
                              key={tag}
                              className="rounded-md bg-slate-100 px-2 py-0.5 text-xs text-slate-700"
                            >
                              {tag}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                    <div>
                      <p className="font-medium text-slate-700">Catatan</p>
                      <p className="text-slate-600">
                        {query.data.notes ?? 'Belum ada catatan.'}
                      </p>
                    </div>
                    <div>
                      <p className="font-medium text-slate-700">Kepentingan</p>
                      <p className="text-slate-600">
                        {getOptionLabel(
                          CRITICALITY_OPTIONS,
                          query.data.criticality,
                        )}
                      </p>
                    </div>
                  </CardContent>
                </Card>
              </div>
            ) : null}

            {activeTab === 'overview' ? (
              <AssetTechnologiesCard assetId={query.data.id} />
            ) : null}

            {activeTab === 'scans' ? (
              <AssetScansPanel assetId={query.data.id} />
            ) : null}

            {activeTab === 'schedules' ? (
              <AssetSchedulesPanel
                assetId={query.data.id}
                verificationStatus={query.data.verification_status}
              />
            ) : null}

            {activeTab === 'baselines' ? (
              <AssetBaselinesPanel assetId={query.data.id} />
            ) : null}

            {activeTab === 'checklist' ? (
              <AssetAssessmentsPanel assetId={query.data.id} />
            ) : null}

            {activeTab === 'log-hunting' ? (
              <WhiteboxLogPanel assetId={query.data.id} />
            ) : null}

            {activeTab === 'source-sast' ? (
              <WhiteboxSourcePanel assetId={query.data.id} />
            ) : null}

            {activeTab === 'whitebox' ? (
              <WhiteboxConfigWizard
                assetId={query.data.id}
                appStack={query.data.app_stack}
                proxyType={query.data.proxy_type}
              />
            ) : null}

            {activeTab === 'dependencies' ? (
              <AssetDependenciesPanel assetId={query.data.id} />
            ) : null}

            {activeTab === 'reports' ? (
              <AssetReportsPanel assetId={query.data.id} />
            ) : null}

            {activeTab === 'greybox' ? (
              <GreyboxProfilesPanel assetId={query.data.id} />
            ) : null}

            {activeTab === 'findings' ? (
              <Card>
                <CardHeader>
                  <h2 className="text-base font-semibold text-slate-950">
                    Daftar Temuan Website
                  </h2>
                </CardHeader>
                <CardContent>
                  {findingsQuery.isLoading ? (
                    <p className="text-sm text-slate-500">Memuat temuan...</p>
                  ) : (findingsQuery.data?.items.length ?? 0) === 0 ? (
                    <p className="text-sm text-slate-500">
                      Belum ada temuan keamanan tercatat untuk website ini.
                    </p>
                  ) : (
                    <div className="divide-y divide-slate-100">
                      {(findingsQuery.data?.items ?? []).map((f) => (
                        <div
                          key={f.id}
                          className="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:justify-between"
                        >
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <SeverityBadge severity={f.severity} />
                              <FindingStatusBadge status={f.status} />
                              <SourceBadge source={f.source} />
                              <ModeBadge mode={f.detection_mode} />
                            </div>
                            <Link
                              to="/findings/$findingId"
                              params={{ findingId: f.id }}
                              className="block font-semibold text-slate-900 hover:text-indigo-600"
                            >
                              {f.title}
                            </Link>
                            <p className="text-xs text-slate-500">
                              {f.rule_code}
                              {f.owasp_category ? ` · ${f.owasp_category}` : ''}
                            </p>
                          </div>
                          <Button asChild variant="outline" size="sm">
                            <Link
                              to="/findings/$findingId"
                              params={{ findingId: f.id }}
                            >
                              Panduan Perbaikan
                            </Link>
                          </Button>
                        </div>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            ) : null}
          </>
        )}
      </div>
    </AppShell>
  )
}
