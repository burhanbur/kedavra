import { apiClient } from '@/lib/api-client'

export interface FindingComment {
  id: string
  finding_id: string
  author_id: string | null
  author_name: string
  body: string
  created_at: string
  updated_at: string
}

export interface FindingEvidence {
  id: string
  finding_id: string
  original_name: string
  mime_type: string
  size_bytes: number
  uploaded_by: string | null
  uploader_name: string
  created_at: string
}

interface Envelope<T> {
  data: T
}

export const ALLOWED_EVIDENCE_EXTENSIONS = [
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.pdf',
  '.txt',
]
export const MAX_EVIDENCE_BYTES = 2 * 1024 * 1024

export const findingCollabApi = {
  async listComments(findingId: string): Promise<FindingComment[]> {
    const { data } = await apiClient.get<Envelope<{ items: FindingComment[] }>>(
      `/findings/${findingId}/comments`,
    )
    return data.data.items
  },

  async createComment(findingId: string, body: string): Promise<FindingComment> {
    const { data } = await apiClient.post<Envelope<FindingComment>>(
      `/findings/${findingId}/comments`,
      { body },
    )
    return data.data
  },

  async updateComment(
    findingId: string,
    commentId: string,
    body: string,
  ): Promise<FindingComment> {
    const { data } = await apiClient.patch<Envelope<FindingComment>>(
      `/findings/${findingId}/comments/${commentId}`,
      { body },
    )
    return data.data
  },

  async deleteComment(findingId: string, commentId: string): Promise<void> {
    await apiClient.delete(`/findings/${findingId}/comments/${commentId}`)
  },

  async listEvidences(findingId: string): Promise<FindingEvidence[]> {
    const { data } = await apiClient.get<Envelope<{ items: FindingEvidence[] }>>(
      `/findings/${findingId}/evidences`,
    )
    return data.data.items
  },

  async uploadEvidence(findingId: string, file: File): Promise<FindingEvidence> {
    const form = new FormData()
    form.append('file', file)
    const { data } = await apiClient.post<Envelope<FindingEvidence>>(
      `/findings/${findingId}/evidences`,
      form,
    )
    return data.data
  },

  async downloadEvidence(findingId: string, evidence: FindingEvidence): Promise<void> {
    const response = await apiClient.get<Blob>(
      `/findings/${findingId}/evidences/${evidence.id}/download`,
      { responseType: 'blob' },
    )
    const url = URL.createObjectURL(response.data)
    const link = document.createElement('a')
    link.href = url
    link.download = evidence.original_name || 'bukti'
    link.rel = 'noopener noreferrer'
    document.body.appendChild(link)
    link.click()
    link.remove()
    URL.revokeObjectURL(url)
  },

  async deleteEvidence(findingId: string, evidenceId: string): Promise<void> {
    await apiClient.delete(`/findings/${findingId}/evidences/${evidenceId}`)
  },
}
