import { apiClient } from '@/lib/api-client'

export type DependencyEcosystem = 'npm' | 'composer' | 'go' | 'pip'
export type DependencyScanStatus = 'queued' | 'running' | 'completed' | 'failed'

export interface DependencyScanItem {
  id: string
  asset_id: string
  ecosystem: DependencyEcosystem
  manifest_name: string
  manifest_hash: string
  status: DependencyScanStatus
  total_packages: number
  vulnerable_count: number
  error_message: string | null
  uploaded_by: string | null
  uploader_name: string
  created_at: string
  finished_at: string | null
}

interface Envelope<T> {
  data: T
}

export const ALLOWED_MANIFEST_NAMES = [
  'composer.lock',
  'package-lock.json',
  'go.sum',
  'requirements.txt',
]
export const MAX_MANIFEST_BYTES = 2 * 1024 * 1024

export const dependenciesApi = {
  async listByAsset(assetId: string): Promise<DependencyScanItem[]> {
    const { data } = await apiClient.get<Envelope<{ items: DependencyScanItem[] }>>(
      `/assets/${assetId}/dependencies/scans`,
    )
    return data.data.items
  },

  async uploadAndScan(assetId: string, file: File): Promise<DependencyScanItem> {
    const form = new FormData()
    form.append('file', file)
    const { data } = await apiClient.post<Envelope<DependencyScanItem>>(
      `/assets/${assetId}/dependencies/scans`,
      form,
    )
    return data.data
  },
}
