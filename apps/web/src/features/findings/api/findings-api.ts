import { apiClient } from '@/lib/api-client'
import type { PaginationMeta } from '@/features/assets/schemas/asset.schema'
import {
  findingEnvelopeSchema,
  findingListEnvelopeSchema,
  type DetectionMode,
  type Finding,
  type FindingSeverity,
  type FindingSource,
  type FindingStatus,
} from '@/features/findings/schemas/finding.schema'
import {
  scanRunEnvelopeSchema,
  type ScanRun,
} from '@/features/scans/schemas/scan.schema'

export interface ListFindingsParams {
  asset_id?: string
  status?: FindingStatus | ''
  severity?: FindingSeverity | ''
  category?: string
  source?: FindingSource | ''
  detection_mode?: DetectionMode | ''
  owasp_category?: string
  rule_code?: string
  search?: string
  page?: number
  per_page?: number
}

export interface FindingListResult {
  items: Finding[]
  meta: PaginationMeta
}

export async function listFindings(
  params: ListFindingsParams = {},
): Promise<FindingListResult> {
  const query: Record<string, string | number> = {
    page: params.page ?? 1,
    per_page: params.per_page ?? 20,
  }
  if (params.asset_id) query.asset_id = params.asset_id
  if (params.status) query.status = params.status
  if (params.severity) query.severity = params.severity
  if (params.category) query.category = params.category
  if (params.source) query.source = params.source
  if (params.detection_mode) query.detection_mode = params.detection_mode
  if (params.owasp_category) query.owasp_category = params.owasp_category
  if (params.rule_code?.trim()) query.rule_code = params.rule_code.trim()
  if (params.search?.trim()) query.search = params.search.trim()
  const response = await apiClient.get('/findings', { params: query })
  const parsed = findingListEnvelopeSchema.parse(response.data)
  return { items: parsed.data, meta: parsed.meta }
}

export async function getFinding(id: string): Promise<Finding> {
  const response = await apiClient.get(`/findings/${encodeURIComponent(id)}`)
  return findingEnvelopeSchema.parse(response.data).data
}

export async function updateFindingStatus(
  id: string,
  status: FindingStatus,
): Promise<Finding> {
  const response = await apiClient.patch(
    `/findings/${encodeURIComponent(id)}/status`,
    { status },
  )
  return findingEnvelopeSchema.parse(response.data).data
}

export async function rescanFinding(id: string): Promise<ScanRun> {
  const response = await apiClient.post(
    `/findings/${encodeURIComponent(id)}/rescan`,
  )
  return scanRunEnvelopeSchema.parse(response.data).data
}
