import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { AssetSchedulesPanel } from './asset-schedules-panel'

const listSpy = vi.fn()
const createSpy = vi.fn()
const updateSpy = vi.fn()
const removeSpy = vi.fn()

vi.mock('@/features/schedules/api/schedules-api', () => ({
  schedulesApi: {
    list: (...args: unknown[]) => listSpy(...args) as Promise<unknown>,
    create: (...args: unknown[]) => createSpy(...args) as Promise<unknown>,
    update: (...args: unknown[]) => updateSpy(...args) as Promise<unknown>,
    remove: (...args: unknown[]) => removeSpy(...args) as Promise<unknown>,
  },
}))

beforeEach(() => {
  listSpy.mockReset()
  createSpy.mockReset()
  updateSpy.mockReset()
  removeSpy.mockReset()
})

describe('AssetSchedulesPanel', () => {
  it('blocks creating schedule on unverified assets and shows warning', async () => {
    listSpy.mockResolvedValue([])
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <AssetSchedulesPanel assetId="a1" verificationStatus="unverified" />
      </QueryClientProvider>,
    )
    expect(
      await screen.findByText(/Website belum terverifikasi kepemilikannya/i),
    ).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Tambah Jadwal/i })).toBeDisabled()
  })

  it('creates, pauses, and lists scan schedules for verified assets', async () => {
    const sample = {
      id: 's1',
      asset_id: 'a1',
      cron_expr: '*/15 * * * *',
      profile: 'safe',
      is_enabled: true,
      next_run_at: '2027-01-02T10:15:00Z',
      last_run_at: null,
      created_by: 'u1',
      created_at: '2027-01-02T10:00:00Z',
      updated_at: '2027-01-02T10:00:00Z',
    }
    listSpy.mockResolvedValue([sample])
    createSpy.mockResolvedValue(sample)
    updateSpy.mockResolvedValue({ ...sample, is_enabled: false, next_run_at: null })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <AssetSchedulesPanel assetId="a1" verificationStatus="verified" />
      </QueryClientProvider>,
    )

    expect(await screen.findByText('*/15 * * * *')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /Setiap 15 menit/i }))
    fireEvent.click(screen.getByRole('button', { name: /Tambah Jadwal/i }))
    expect(await screen.findByText(/Jadwal scan otomatis berhasil dibuat/i)).toBeInTheDocument()
    expect(createSpy).toHaveBeenCalledWith('a1', {
      cron_expr: '*/15 * * * *',
      profile: 'safe',
      is_enabled: true,
    })

    fireEvent.click(screen.getByRole('button', { name: /^Jeda$/i }))
    expect(await screen.findByText(/Jadwal scan dijeda/i)).toBeInTheDocument()
    expect(updateSpy).toHaveBeenCalledWith('a1', 's1', { is_enabled: false })
  })
})
