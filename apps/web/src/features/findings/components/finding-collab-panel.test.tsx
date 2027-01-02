import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { FindingCollabPanel } from './finding-collab-panel'

const uploadSpy = vi.fn()

vi.mock('@/features/findings/api/finding-collab-api', () => ({
  ALLOWED_EVIDENCE_EXTENSIONS: ['.png', '.jpg', '.jpeg', '.webp', '.pdf', '.txt'],
  MAX_EVIDENCE_BYTES: 2 * 1024 * 1024,
  findingCollabApi: {
    listComments: vi.fn().mockResolvedValue([
      {
        id: 'c1',
        finding_id: 'f1',
        author_id: 'u1',
        author_name: 'Alice',
        body: '<script>alert(1)</script> sudah ditambal',
        created_at: '2027-01-02T01:00:00Z',
        updated_at: '2027-01-02T01:00:00Z',
      },
    ]),
    listEvidences: vi.fn().mockResolvedValue([
      {
        id: 'e1',
        finding_id: 'f1',
        original_name: 'proof.png',
        mime_type: 'image/png',
        size_bytes: 2048,
        uploaded_by: 'u1',
        uploader_name: 'Alice',
        created_at: '2027-01-02T01:00:00Z',
      },
    ]),
    createComment: vi.fn(),
    updateComment: vi.fn(),
    deleteComment: vi.fn(),
    uploadEvidence: (...args: unknown[]) => { uploadSpy(...args); return Promise.resolve(null) },
    downloadEvidence: vi.fn(),
    deleteEvidence: vi.fn(),
  },
}))

describe('FindingCollabPanel', () => {
  it('renders comments as plain text and rejects disallowed file extensions', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <FindingCollabPanel findingId="f1" />
      </QueryClientProvider>,
    )

    expect(
      await screen.findByText('<script>alert(1)</script> sudah ditambal'),
    ).toBeInTheDocument()
    expect(await screen.findByText('proof.png')).toBeInTheDocument()

    const input = document.getElementById('finding-evidence-file') as HTMLInputElement
    const badFile = new File(['<html></html>'], 'evil.html', { type: 'text/html' })
    fireEvent.change(input, { target: { files: [badFile] } })

    expect(
      await screen.findByText(/Jenis file tidak diizinkan/i),
    ).toBeInTheDocument()
    expect(uploadSpy).not.toHaveBeenCalled()
  })
})
