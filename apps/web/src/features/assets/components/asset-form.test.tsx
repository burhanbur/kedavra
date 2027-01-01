import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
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
})
