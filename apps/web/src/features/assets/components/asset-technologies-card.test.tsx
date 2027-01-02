import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  get: vi.fn(),
}))

vi.mock('@/lib/api-client', () => ({
  apiClient: { get: mocks.get },
}))

import { AssetTechnologiesCard } from './asset-technologies-card'

describe('AssetTechnologiesCard', () => {
  it('renders detected technologies with EOL warning badge', async () => {
    mocks.get.mockResolvedValue({
      data: {
        data: [
          {
            id: 't-1',
            asset_id: 'a-1',
            name: 'PHP',
            version: '7.4.33',
            category: 'language',
            confidence: 'high',
            is_eol: true,
            eol_reason: 'PHP 7.4.33 sudah EOL. Upgrade ke PHP 8.2+.',
            first_seen_at: '2027-01-01T00:00:00Z',
            last_seen_at: '2027-01-02T00:00:00Z',
          },
          {
            id: 't-2',
            asset_id: 'a-1',
            name: 'Laravel',
            version: '',
            category: 'framework',
            confidence: 'high',
            is_eol: false,
            first_seen_at: '2027-01-01T00:00:00Z',
            last_seen_at: '2027-01-02T00:00:00Z',
          },
        ],
      },
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <AssetTechnologiesCard assetId="a-1" />
      </QueryClientProvider>,
    )

    expect(await screen.findByText('PHP 7.4.33')).toBeTruthy()
    expect(screen.getByText('Laravel')).toBeTruthy()
    expect(screen.getByText('EOL / Usang')).toBeTruthy()
    expect(screen.getByText(/Upgrade ke PHP 8.2\+/i)).toBeTruthy()
  })
})
