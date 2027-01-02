import { apiClient } from '@/lib/api-client'

export type GitProvider = 'github' | 'gitlab' | 'gitea' | 'generic'

export interface AssetRepositoryItem {
  id: string
  asset_id: string
  provider: GitProvider
  repo_url: string
  default_branch: string
  has_token: boolean
  is_active: boolean
  last_synced_at: string | null
  created_at: string
}

export interface WhiteboxScanItem {
  id: string
  asset_id: string
  input_type: string
  status: string
  findings_count: number
  summary_json: {
    extracted_files?: number
    skipped_files?: number
    rejected_sensitive?: number
    workspace_purged?: boolean
  }
  error_message?: string | null
  created_at: string
  finished_at: string | null
}

export interface CreateRepositoryPayload {
  provider: GitProvider
  repo_url: string
  default_branch?: string
  token?: string
}

interface Envelope<T> {
  data: T
}

export const MAX_ZIP_BYTES = 50 * 1024 * 1024

export const whiteboxSastApi = {
  async listRepositories(assetId: string): Promise<AssetRepositoryItem[]> {
    const { data } = await apiClient.get<Envelope<{ items: AssetRepositoryItem[] }>>(
      `/assets/${assetId}/repositories`,
    )
    return data.data.items
  },

  async addRepository(
    assetId: string,
    payload: CreateRepositoryPayload,
  ): Promise<AssetRepositoryItem> {
    const { data } = await apiClient.post<Envelope<AssetRepositoryItem>>(
      `/assets/${assetId}/repositories`,
      payload,
    )
    return data.data
  },

  async deleteRepository(assetId: string, repoId: string): Promise<void> {
    await apiClient.delete(`/assets/${assetId}/repositories/${repoId}`)
  },

  async listScans(assetId: string): Promise<WhiteboxScanItem[]> {
    const { data } = await apiClient.get<Envelope<{ items: WhiteboxScanItem[] }>>(
      `/assets/${assetId}/whitebox/scans`,
    )
    return data.data.items
  },

  async scanZip(assetId: string, file: File): Promise<WhiteboxScanItem> {
    const form = new FormData()
    form.append('file', file)
    const { data } = await apiClient.post<Envelope<WhiteboxScanItem>>(
      `/assets/${assetId}/whitebox/scans/zip`,
      form,
    )
    return data.data
  },
}
