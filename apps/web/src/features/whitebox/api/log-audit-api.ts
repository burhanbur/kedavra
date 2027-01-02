import { apiClient } from '@/lib/api-client'

export type LogInputType = 'access_log' | 'app_log'

export interface LogCounter {
  key: string
  count: number
}

export interface LogAnomaly {
  rule_code: string
  severity: string
  owasp_category: string
  count: number
  title: string
  summary_plain: string
  impact_plain: string
  remediation_steps: string
}

export interface LogAuditResponse {
  scan_id: string
  status: string
  input_type: LogInputType
  workspace_purged: boolean
  ai_summary?: string
  error_message: string | null
  persisted_count: number
  analysis: {
    total_lines: number
    unique_ips: number
    status_404_count: number
    status_500_count: number
    suspicious_hits: number
    top_ips: LogCounter[]
    top_paths: LogCounter[]
    anomalies: LogAnomaly[]
    redacted_count: number
  }
}

export interface LogAuditPayload {
  input_type: LogInputType
  filename?: string
  content: string
  is_client_redacted: boolean
  persist_findings: boolean
}

interface Envelope<T> {
  data: T
}

export const logAuditApi = {
  async analyze(assetId: string, payload: LogAuditPayload): Promise<LogAuditResponse> {
    const { data } = await apiClient.post<Envelope<LogAuditResponse>>(
      `/assets/${assetId}/whitebox/scans/logs`,
      payload,
    )
    return data.data
  },
}
