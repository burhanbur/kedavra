import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { NotificationsPage } from './notifications-page'

const listChannelsSpy = vi.fn()
const createChannelSpy = vi.fn()
const testChannelSpy = vi.fn()
const listDeliveriesSpy = vi.fn()

vi.mock('@tanstack/react-router', () => ({
  useNavigate: () => vi.fn(),
  Link: ({ children, to }: { children: React.ReactNode; to: string }) => (
    <a href={to}>{children}</a>
  ),
}))

vi.mock('@/features/notifications/api/notifications-api', () => ({
  notificationsApi: {
    listChannels: (...args: unknown[]) => listChannelsSpy(...args) as Promise<unknown>,
    createChannel: (...args: unknown[]) => createChannelSpy(...args) as Promise<unknown>,
    testChannel: (...args: unknown[]) => testChannelSpy(...args) as Promise<unknown>,
    deleteChannel: vi.fn(),
    toggleChannel: vi.fn(),
    listDeliveries: (...args: unknown[]) => listDeliveriesSpy(...args) as Promise<unknown>,
  },
}))

beforeEach(() => {
  listChannelsSpy.mockReset()
  createChannelSpy.mockReset()
  testChannelSpy.mockReset()
  listDeliveriesSpy.mockReset()
})

describe('NotificationsPage', () => {
  it('renders masked channels, clears secret after create, and sends test alert', async () => {
    const channel = {
      id: 'c1',
      name: 'Tim IT Telegram',
      channel_type: 'telegram',
      min_severity: 'high',
      is_active: true,
      summary: { chat_id: '****4321', has_bot_token: true },
      created_by: 'u1',
      created_at: '2027-01-02T10:00:00Z',
      updated_at: '2027-01-02T10:00:00Z',
    }
    listChannelsSpy.mockResolvedValue([channel])
    listDeliveriesSpy.mockResolvedValue([])
    createChannelSpy.mockResolvedValue(channel)
    testChannelSpy.mockResolvedValue(undefined)

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <NotificationsPage />
      </QueryClientProvider>,
    )

    expect(await screen.findByText(/Tim IT Telegram/i)).toBeInTheDocument()
    expect(screen.getByText(/\*\*\*\*4321/)).toBeInTheDocument()

    const tokenInput = screen.getByLabelText(/Bot Token Telegram/i)
    fireEvent.change(screen.getByLabelText(/Nama Channel/i), { target: { value: 'Alert Baru' } })
    fireEvent.change(tokenInput, { target: { value: 'SYNTH_TG_TOKEN' } })
    fireEvent.change(screen.getByLabelText(/Chat ID Telegram/i), { target: { value: '123456' } })
    fireEvent.click(screen.getByRole('button', { name: /Simpan Channel/i }))

    expect(await screen.findByText(/berhasil ditambahkan & dienkripsi/i)).toBeInTheDocument()
    expect(tokenInput).toHaveValue('')

    fireEvent.click(screen.getByRole('button', { name: /^Tes$/i }))
    expect(await screen.findByText(/Notifikasi tes berhasil dikirim/i)).toBeInTheDocument()
    expect(testChannelSpy).toHaveBeenCalledWith('c1')
  })
})
