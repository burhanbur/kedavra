import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { Asset } from '@/features/assets/schemas/asset.schema'
import {
  checkVerification,
  createVerificationChallenge,
  listVerifications,
} from '@/features/assets/api/verifications-api'
import { VerificationWizard } from './verification-wizard'

vi.mock('@/features/assets/api/verifications-api', () => ({
  listVerifications: vi.fn(),
  createVerificationChallenge: vi.fn(),
  checkVerification: vi.fn(),
}))

const sampleAsset: Asset = {
  id: '01950000-0000-7000-8000-000000000001',
  name: 'Portal Akademik',
  base_url: 'https://portal.kampus.ac.id',
  hostname: 'portal.kampus.ac.id',
  environment: 'production',
  app_stack: 'laravel',
  proxy_type: 'nginx',
  criticality: 'high',
  verification_status: 'unverified',
  verified_at: null,
  owner_id: '01950000-0000-7000-8000-000000000002',
  active_scan_approved_by: null,
  active_scan_approved_at: null,
  health_score: null,
  last_scan_at: null,
  tags: [],
  notes: null,
  created_at: '2027-01-01T00:00:00Z',
  updated_at: '2027-01-01T00:00:00Z',
}

function renderWithQuery(asset: Asset) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return render(
    <QueryClientProvider client={client}>
      <VerificationWizard asset={asset} />
    </QueryClientProvider>,
  )
}

describe('VerificationWizard', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('creates DNS TXT challenge, displays copy-paste instructions, and triggers check', async () => {
    const user = userEvent.setup()
    vi.mocked(listVerifications).mockResolvedValue([])
    vi.mocked(createVerificationChallenge).mockResolvedValue({
      id: '01950000-0000-7000-8000-000000000010',
      asset_id: sampleAsset.id,
      method: 'dns_txt',
      status: 'pending',
      last_error: null,
      expires_at: '2027-01-02T00:00:00Z',
      verified_at: null,
      created_at: '2027-01-01T00:00:00Z',
      token: 'kedavra-verify-abcdef1234567890',
      instructions: {
        dns_record_name: '_kedavra-verify.portal.kampus.ac.id',
        dns_record_value: 'kedavra-verify-abcdef1234567890',
      },
    })
    vi.mocked(checkVerification).mockResolvedValue({
      id: '01950000-0000-7000-8000-000000000010',
      asset_id: sampleAsset.id,
      method: 'dns_txt',
      status: 'failed',
      last_error:
        'Record TXT pada _kedavra-verify.portal.kampus.ac.id belum ditemukan atau gagal diperiksa.',
      expires_at: '2027-01-02T00:00:00Z',
      verified_at: null,
      created_at: '2027-01-01T00:00:00Z',
    })

    renderWithQuery(sampleAsset)

    await user.click(
      screen.getByRole('button', { name: 'Buat Kode Verifikasi' }),
    )

    expect(createVerificationChallenge).toHaveBeenCalledWith(
      sampleAsset.id,
      'dns_txt',
    )
    expect(
      await screen.findByText('_kedavra-verify.portal.kampus.ac.id'),
    ).toBeVisible()
    expect(
      screen.getByText('kedavra-verify-abcdef1234567890'),
    ).toBeVisible()

    await user.click(
      screen.getByRole('button', { name: 'Cek Verifikasi Sekarang' }),
    )
    expect(checkVerification).toHaveBeenCalledWith(
      sampleAsset.id,
      '01950000-0000-7000-8000-000000000010',
    )
  })

  it('switches to meta_tag method and displays HTML snippet', async () => {
    const user = userEvent.setup()
    vi.mocked(listVerifications).mockResolvedValue([
      {
        id: '01950000-0000-7000-8000-000000000099',
        asset_id: sampleAsset.id,
        method: 'http_well_known',
        status: 'failed',
        last_error: 'File verifikasi belum dapat diakses (HTTP 404).',
        expires_at: '2027-01-02T00:00:00Z',
        verified_at: null,
        created_at: '2027-01-01T00:00:00Z',
      },
    ])
    vi.mocked(createVerificationChallenge).mockResolvedValue({
      id: '01950000-0000-7000-8000-000000000020',
      asset_id: sampleAsset.id,
      method: 'meta_tag',
      status: 'pending',
      last_error: null,
      expires_at: '2027-01-02T00:00:00Z',
      verified_at: null,
      created_at: '2027-01-01T00:00:00Z',
      token: 'kedavra-verify-meta1234',
      instructions: {
        meta_tag_url: 'https://portal.kampus.ac.id',
        meta_tag_html:
          '<meta name="kedavra-verification" content="kedavra-verify-meta1234" />',
      },
    })

    renderWithQuery(sampleAsset)

    expect(
      await screen.findByText('Pengecekan terakhir gagal'),
    ).toBeVisible()

    await user.click(screen.getByRole('button', { name: /Tag Meta HTML/i }))
    await user.click(
      screen.getByRole('button', { name: 'Buat Kode Verifikasi' }),
    )

    expect(createVerificationChallenge).toHaveBeenCalledWith(
      sampleAsset.id,
      'meta_tag',
    )
    expect(
      await screen.findByText(
        '<meta name="kedavra-verification" content="kedavra-verify-meta1234" />',
      ),
    ).toBeVisible()
  })
})
