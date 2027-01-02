import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  listGreyboxProfiles: vi.fn(),
  createGreyboxProfile: vi.fn(),
  toggleGreyboxProfile: vi.fn(),
  deleteGreyboxProfile: vi.fn(),
}))

vi.mock('@/features/greybox/api/greybox-api', () => mocks)

import { GreyboxProfilesPanel } from './greybox-profiles-panel'

describe('GreyboxProfilesPanel', () => {
  it('shows non-admin warning, renders masked profiles only, and clears secret after save', async () => {
    mocks.listGreyboxProfiles.mockResolvedValue([
      {
        id: 'gb-1',
        asset_id: 'asset-1',
        name: 'Akun User Uji',
        auth_type: 'bearer_token',
        role_label: 'standard_user',
        is_active: true,
        expires_at: '2027-01-05T00:00:00Z',
        is_expired: false,
        secret_configured: true,
        secret_mask: '[tersimpan - terenkripsi]',
        created_at: '2027-01-02T01:00:00Z',
        updated_at: '2027-01-02T01:00:00Z',
      },
    ])
    mocks.createGreyboxProfile.mockResolvedValue({
      id: 'gb-2',
      asset_id: 'asset-1',
      name: 'Akun Baru',
      auth_type: 'bearer_token',
      role_label: 'standard_user',
      is_active: true,
      expires_at: '2027-01-05T00:00:00Z',
      is_expired: false,
      secret_configured: true,
      secret_mask: '[tersimpan - terenkripsi]',
      created_at: '2027-01-02T01:00:00Z',
      updated_at: '2027-01-02T01:00:00Z',
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <GreyboxProfilesPanel assetId="asset-1" />
      </QueryClientProvider>,
    )

    expect(
      await screen.findByText(/Gunakan HANYA akun test non-admin/i),
    ).toBeTruthy()
    expect(await screen.findByText('Akun User Uji')).toBeTruthy()
    expect(screen.getByText(/\[tersimpan - terenkripsi\]/)).toBeTruthy()

    const nameInput = screen.getByLabelText<HTMLInputElement>('Nama Profil')
    const secretInput = screen.getByLabelText<HTMLInputElement>(
      'Secret / Token (disembunyikan)',
    )
    fireEvent.change(nameInput, { target: { value: 'Akun Baru' } })
    fireEvent.change(secretInput, { target: { value: 'synth-secret-val' } })
    fireEvent.click(
      screen.getByRole('button', { name: 'Simpan Profil Terenkripsi' }),
    )

    await waitFor(() => {
      expect(mocks.createGreyboxProfile).toHaveBeenCalledTimes(1)
    })
    expect(secretInput.value).toBe('')
    expect(
      await screen.findByText(/berhasil disimpan secara terenkripsi/i),
    ).toBeTruthy()
  })
})
