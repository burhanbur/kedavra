import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import type { Asset } from '@/features/assets/schemas/asset.schema'
import { AssetForm } from './asset-form'

describe('AssetForm', () => {
  it('shows validation error for invalid URL with credentials', async () => {
    const user = userEvent.setup()
    const onSubmit = vi.fn()

    render(
      <AssetForm
        submitLabel="Simpan Website"
        isSubmitting={false}
        onSubmit={onSubmit}
        onCancel={vi.fn()}
      />,
    )

    await user.type(screen.getByLabelText('Nama Website / Aplikasi'), 'Portal')
    await user.type(
      screen.getByLabelText('URL Website'),
      'https://user:pass@kampus.ac.id',
    )
    await user.click(screen.getByRole('button', { name: 'Simpan Website' }))

    expect(
      await screen.findByText(
        'Gunakan URL http/https yang valid tanpa kredensial, query string, atau fragment.',
      ),
    ).toBeVisible()
    expect(onSubmit).not.toHaveBeenCalled()
  })

  it('submits normalized payload with selected stack and proxy presets', async () => {
    const user = userEvent.setup()
    const onSubmit = vi.fn()

    render(
      <AssetForm
        submitLabel="Simpan Website"
        isSubmitting={false}
        onSubmit={onSubmit}
        onCancel={vi.fn()}
      />,
    )

    await user.type(
      screen.getByLabelText('Nama Website / Aplikasi'),
      'OJS Jurnal',
    )
    await user.type(
      screen.getByLabelText('URL Website'),
      'https://jurnal.kampus.ac.id',
    )
    await user.selectOptions(screen.getByLabelText('Stack Aplikasi'), 'ojs')
    await user.selectOptions(
      screen.getByLabelText('Proxy / Gateway'),
      'haproxy',
    )
    await user.type(
      screen.getByLabelText('Tag (pisahkan dengan koma)'),
      'Jurnal, publik, jurnal',
    )
    await user.click(screen.getByRole('button', { name: 'Simpan Website' }))

    expect(onSubmit).toHaveBeenCalledWith({
      name: 'OJS Jurnal',
      base_url: 'https://jurnal.kampus.ac.id',
      environment: 'production',
      app_stack: 'ojs',
      proxy_type: 'haproxy',
      criticality: 'medium',
      tags: ['jurnal', 'publik'],
      notes: null,
    })
  })

  it('submits notes as null when clearing existing notes in edit mode', async () => {
    const user = userEvent.setup()
    const onSubmit = vi.fn()
    const initialAsset: Asset = {
      id: '01950000-0000-7000-8000-000000000001',
      name: 'Portal Akademik',
      base_url: 'https://portal.kampus.ac.id',
      hostname: 'portal.kampus.ac.id',
      environment: 'production',
      app_stack: 'laravel',
      proxy_type: 'nginx',
      criticality: 'high',
      verification_status: 'verified',
      verified_at: '2027-01-01T00:00:00Z',
      owner_id: '01950000-0000-7000-8000-000000000002',
      active_scan_approved_by: null,
      active_scan_approved_at: null,
      health_score: null,
      last_scan_at: null,
      tags: ['akademik'],
      notes: 'Catatan lama yang akan dihapus',
      created_at: '2027-01-01T00:00:00Z',
      updated_at: '2027-01-01T00:00:00Z',
    }

    render(
      <AssetForm
        initialAsset={initialAsset}
        submitLabel="Simpan Perubahan"
        isSubmitting={false}
        onSubmit={onSubmit}
        onCancel={vi.fn()}
      />,
    )

    const notesInput = screen.getByLabelText('Catatan (opsional)')
    expect(notesInput).toHaveValue('Catatan lama yang akan dihapus')
    await user.clear(notesInput)
    await user.click(screen.getByRole('button', { name: 'Simpan Perubahan' }))

    expect(onSubmit).toHaveBeenCalledWith({
      name: 'Portal Akademik',
      base_url: 'https://portal.kampus.ac.id',
      environment: 'production',
      app_stack: 'laravel',
      proxy_type: 'nginx',
      criticality: 'high',
      tags: ['akademik'],
      notes: null,
    })
  })
})
