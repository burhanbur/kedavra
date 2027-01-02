import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { WhiteboxSourcePanel } from './whitebox-source-panel'

const scanZipSpy = vi.fn()
let nextScanResponse = {
  id: 's1',
  asset_id: 'a1',
  input_type: 'source_zip',
  status: 'completed',
  findings_count: 1,
  summary_json: { extracted_files: 1, skipped_files: 0, rejected_sensitive: 0, workspace_purged: false },
  error_message: null as string | null,
  created_at: '2027-01-02T04:31:00Z',
  finished_at: '2027-01-02T04:31:01Z',
}

vi.mock('@/features/whitebox/api/whitebox-sast-api', () => ({
  MAX_ZIP_BYTES: 50 * 1024 * 1024,
  whiteboxSastApi: {
    listRepositories: vi.fn().mockResolvedValue([
      {
        id: 'repo1',
        asset_id: 'a1',
        provider: 'github',
        repo_url: 'https://github.com/org/app.git',
        default_branch: 'main',
        has_token: true,
        is_active: true,
        last_synced_at: null,
        created_at: '2027-01-02T04:30:00Z',
      },
    ]),
    listScans: vi.fn().mockResolvedValue([]),
    addRepository: vi.fn(),
    deleteRepository: vi.fn(),
    scanZip: (...args: unknown[]) => {
      scanZipSpy(...args)
      return Promise.resolve(nextScanResponse)
    },
  },
}))

describe('WhiteboxSourcePanel', () => {
  it('shows masked repo token status and rejects non-zip uploads', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <WhiteboxSourcePanel assetId="a1" />
      </QueryClientProvider>,
    )

    expect(await screen.findByText('https://github.com/org/app.git')).toBeInTheDocument()
    expect(screen.getByText(/Tersimpan terenkripsi/i)).toBeInTheDocument()

    const input = document.getElementById('whitebox-zip-file') as HTMLInputElement
    fireEvent.change(input, {
      target: { files: [new File(['bad'], 'dump.sql', { type: 'text/plain' })] },
    })
    expect(await screen.findByText(/Hanya file arsip \.zip/i)).toBeInTheDocument()
    expect(scanZipSpy).not.toHaveBeenCalled()
  })

  it('shows truthful warning when workspace_purged is false or status is failed', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <WhiteboxSourcePanel assetId="a1" />
      </QueryClientProvider>,
    )
    const input = document.getElementById('whitebox-zip-file') as HTMLInputElement

    nextScanResponse = {
      ...nextScanResponse,
      status: 'completed',
      summary_json: { workspace_purged: false, extracted_files: 1, skipped_files: 0, rejected_sensitive: 0 },
      error_message: null,
    }
    fireEvent.change(input, {
      target: { files: [new File(['zip'], 'a.zip', { type: 'application/zip' })] },
    })
    expect(await screen.findByText(/pembersihan workspace sementara gagal/i)).toBeInTheDocument()
    expect(screen.queryByRole('status')).not.toBeInTheDocument()

    nextScanResponse = {
      ...nextScanResponse,
      status: 'failed',
      summary_json: { workspace_purged: true, extracted_files: 1, skipped_files: 0, rejected_sensitive: 0 },
      error_message: 'Pemindaian source code tidak lengkap.',
    }
    fireEvent.change(input, {
      target: { files: [new File(['zip'], 'b.zip', { type: 'application/zip' })] },
    })
    expect(await screen.findByText(/Pemindaian source code tidak lengkap/i)).toBeInTheDocument()
  })
})
