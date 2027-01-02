import { apiClient } from '@/lib/api-client'

export type ConfigAuditInputType =
  | 'env_redacted'
  | 'server_config'
  | 'proxy_config'

export interface AuditFinding {
  rule_code: string
  category: string
  severity: string
  owasp_category: string
  title: string
  summary_plain: string
  impact_plain: string
  remediation_steps: string
}

export interface PlaybookItem {
  title: string
  risk: string
  action: string
  owasp_category: string
}

export interface PlaybookResponse {
  app_stack: string
  proxy_type: string
  items: PlaybookItem[]
}

export interface ConfigAuditResponse {
  input_type: ConfigAuditInputType
  app_stack: string
  proxy_type: string
  findings_count: number
  persisted_count: number
  redacted_key_count: number
  findings: AuditFinding[]
  playbook: PlaybookResponse
}

export interface ConfigAuditPayload {
  input_type: ConfigAuditInputType
  filename?: string
  content: string
  is_client_redacted: boolean
  persist_findings: boolean
}

interface Envelope<T> {
  data: T
}

export const configAuditApi = {
  async getPlaybook(assetId: string): Promise<PlaybookResponse> {
    const { data } = await apiClient.get<Envelope<PlaybookResponse>>(
      `/assets/${assetId}/whitebox/config-audit/playbooks`,
    )
    return data.data
  },

  async runAudit(
    assetId: string,
    payload: ConfigAuditPayload,
  ): Promise<ConfigAuditResponse> {
    const { data } = await apiClient.post<Envelope<ConfigAuditResponse>>(
      `/assets/${assetId}/whitebox/config-audit`,
      payload,
    )
    return data.data
  },
}
