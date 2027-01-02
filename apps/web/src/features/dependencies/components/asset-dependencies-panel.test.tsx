import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { AssetDependenciesPanel } from './asset-dependencies-panel'

const uploadSpy = vi.fn()

vi.mock('@/features/dependencies/api/dependencies-api', () => ({
  ALLOWED_MANIFEST_NAMES: [
    'composer.lock',
    'package-lock.json',
    'go.sum',
    'requirements.txt',
  ],
  MAX_MANIFEST_BYTES: 2 * 1024 * 1024,
  dependenciesApi: {
    listByAsset: vi.fn().mockResolvedValue([
      {
        id: 'd1',
        asset_id: 'a1',
        ecosystem: 'composer',
        manifest_name: 'composer.lock',
        manifest_hash: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
        status: 'completed',
        total_packages: 42,
        vulnerable_count: 1,
        error_message: null,
        uploaded_by: 'u1',
        uploader_name: 'Alice',
        created_at: '2027-01-02T04:20:00Z',
        finished_at: '2027-01-02T04:20:01Z',
      },
    ]),
    uploadAndScan: (...args: unknown[]) => {
      uploadSpy(...args)
      return Promise.resolve({
        id: 'd2',
        asset_id: 'a1',
        ecosystem: 'npm',
        manifest_name: 'package-lock.json',
        manifest_hash: '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
        status: 'completed',
        total_packages: 10,
        vulnerable_count: 0,
        error_message: null,
        uploaded_by: 'u1',
        uploader_name: 'Alice',
        created_at: '2027-01-02T04:21:00Z',
        finished_at: '2027-01-02T04:21:01Z',
      })
    },
  },
}))

describe('AssetDependenciesPanel', () => {
  it('shows history and rejects unsupported manifest filenames', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <AssetDependenciesPanel assetId="a1" />
      </QueryClientProvider>,
    )

    expect(await screen.findByText('composer.lock')).toBeInTheDocument()
    const input = document.getElementById('dependency-manifest-file') as HTMLInputElement
    fireEvent.change(input, {
      target: { files: [new File(['<?php'], 'index.php', { type: 'text/plain' })] },
    })

    expect(await screen.findByText(/Nama file tidak didukung/i)).toBeInTheDocument()
    expect(uploadSpy).not.toHaveBeenCalled()
  })
})
