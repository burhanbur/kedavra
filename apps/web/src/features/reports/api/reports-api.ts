import { apiClient } from '@/lib/api-client'

export type ReportFormat = 'markdown' | 'html' | 'pdf'

export interface ReportSummarySnapshot {
  categories_covered?: number
  categories_total?: number
  open_findings_total?: number
  can_claim_secure?: boolean
  include_ai?: boolean
  size_bytes?: number
}

export interface ReportItem {
  id: string
  asset_id: string
  scan_run_id: string | null
  format: ReportFormat
  title: string
  score_snapshot: number | null
  summary_snapshot: ReportSummarySnapshot
  generated_by: string | null
  generator_name: string
  created_at: string
}

export interface GenerateReportPayload {
  format: ReportFormat
  title?: string
  include_ai?: boolean
}

interface Envelope<T> {
  data: T
}

function formatExtension(format: ReportFormat): string {
  switch (format) {
    case 'markdown':
      return '.md'
    case 'html':
      return '.html'
    case 'pdf':
      return '.pdf'
  }
}

export const reportsApi = {
  async listByAsset(assetId: string): Promise<ReportItem[]> {
    const { data } = await apiClient.get<Envelope<{ items: ReportItem[] }>>(
      `/assets/${assetId}/reports`,
    )
    return data.data.items
  },

  async generate(
    assetId: string,
    payload: GenerateReportPayload,
  ): Promise<ReportItem> {
    const { data } = await apiClient.post<Envelope<ReportItem>>(
      `/assets/${assetId}/reports`,
      payload,
    )
    return data.data
  },

  async download(assetId: string, report: ReportItem): Promise<void> {
    const response = await apiClient.get<Blob>(
      `/assets/${assetId}/reports/${report.id}/download`,
      { responseType: 'blob' },
    )
    const url = URL.createObjectURL(response.data)
    const link = document.createElement('a')
    link.href = url
    link.download = `kedavra-report-${report.id.slice(0, 8)}${formatExtension(report.format)}`
    link.rel = 'noopener noreferrer'
    document.body.appendChild(link)
    link.click()
    link.remove()
    URL.revokeObjectURL(url)
  },
}
