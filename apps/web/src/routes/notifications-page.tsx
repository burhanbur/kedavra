import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { Bell, Send, Trash2 } from 'lucide-react'
import { AppShell } from '@/components/layout/app-shell'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  notificationsApi,
  type NotificationChannelType,
  type NotificationMinSeverity,
} from '@/features/notifications/api/notifications-api'
import { normalizeApiError } from '@/lib/api-error'

export function NotificationsPage() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()

  const [name, setName] = useState('')
  const [channelType, setChannelType] = useState<NotificationChannelType>('telegram')
  const [minSeverity, setMinSeverity] = useState<NotificationMinSeverity>('high')
  const [botToken, setBotToken] = useState('')
  const [chatId, setChatId] = useState('')
  const [webhookUrl, setWebhookUrl] = useState('')
  const [webhookSecret, setWebhookSecret] = useState('')
  const [smtpHost, setSmtpHost] = useState('')
  const [smtpPort, setSmtpPort] = useState('587')
  const [smtpUser, setSmtpUser] = useState('')
  const [smtpPass, setSmtpPass] = useState('')
  const [fromEmail, setFromEmail] = useState('')
  const [toEmail, setToEmail] = useState('')
  const [feedback, setFeedback] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const channelsQuery = useQuery({
    queryKey: ['notification-channels'],
    queryFn: () => notificationsApi.listChannels(),
  })
  const deliveriesQuery = useQuery({
    queryKey: ['notification-deliveries'],
    queryFn: () => notificationsApi.listDeliveries(),
  })

  const createMutation = useMutation({
    mutationFn: () => {
      const config =
        channelType === 'telegram'
          ? { bot_token: botToken.trim(), chat_id: chatId.trim() }
          : channelType === 'webhook'
            ? {
                url: webhookUrl.trim(),
                ...(webhookSecret.trim() ? { secret_header: webhookSecret.trim() } : {}),
              }
            : {
                smtp_host: smtpHost.trim(),
                smtp_port: Number(smtpPort) || 587,
                username: smtpUser.trim(),
                password: smtpPass,
                from_email: fromEmail.trim(),
                to_email: toEmail.trim(),
              }
      return notificationsApi.createChannel({
        name: name.trim(),
        channel_type: channelType,
        min_severity: minSeverity,
        is_active: true,
        config,
      })
    },
    onSuccess: () => {
      setErrorMsg(null)
      setFeedback('Channel notifikasi berhasil ditambahkan & dienkripsi.')
      setName('')
      setBotToken('')
      setChatId('')
      setWebhookUrl('')
      setWebhookSecret('')
      setSmtpPass('')
      void queryClient.invalidateQueries({ queryKey: ['notification-channels'] })
    },
    onError: (err) => {
      setFeedback(null)
      setErrorMsg(normalizeApiError(err).message)
    },
  })

  const testMutation = useMutation({
    mutationFn: (id: string) => notificationsApi.testChannel(id),
    onSuccess: () => {
      setErrorMsg(null)
      setFeedback('Notifikasi tes berhasil dikirim.')
    },
    onError: (err) => {
      setFeedback(null)
      setErrorMsg(normalizeApiError(err).message)
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => notificationsApi.deleteChannel(id),
    onSuccess: () => {
      setErrorMsg(null)
      setFeedback('Channel notifikasi dihapus.')
      void queryClient.invalidateQueries({ queryKey: ['notification-channels'] })
    },
    onError: (err) => {
      setFeedback(null)
      setErrorMsg(normalizeApiError(err).message)
    },
  })

  const toggleMutation = useMutation({
    mutationFn: ({ id, isActive }: { id: string; isActive: boolean }) =>
      notificationsApi.toggleChannel(id, isActive),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['notification-channels'] })
    },
    onError: (err) => setErrorMsg(normalizeApiError(err).message),
  })

  function handleCreate() {
    setFeedback(null)
    setErrorMsg(null)
    if (name.trim().length < 2) {
      setErrorMsg('Nama channel minimal 2 karakter.')
      return
    }
    createMutation.mutate()
  }

  return (
    <AppShell onLogout={() => void navigate({ to: '/login', replace: true })}>
      <div className="space-y-6">
        <div className="flex items-center gap-2">
          <Bell className="size-6 text-indigo-600" aria-hidden />
          <div>
            <h1 className="text-xl font-semibold text-slate-950">Notifikasi &amp; Alerting</h1>
            <p className="text-sm text-slate-500">
              Kelola channel peringatan dini (Telegram, Email SMTP, Webhook HTTPS) yang disimpan terenkripsi AES-256-GCM.
            </p>
          </div>
        </div>

        <Card>
          <CardHeader>
            <h2 className="text-base font-semibold text-slate-950">Tambah Channel Notifikasi</h2>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="space-y-1">
                <label htmlFor="notif-name" className="block text-sm font-medium text-slate-700">
                  Nama Channel
                </label>
                <input
                  id="notif-name"
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Tim IT Telegram"
                  className="h-10 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="notif-type" className="block text-sm font-medium text-slate-700">
                  Tipe Channel
                </label>
                <select
                  id="notif-type"
                  value={channelType}
                  onChange={(e) => setChannelType(e.target.value as NotificationChannelType)}
                  className="h-10 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm"
                >
                  <option value="telegram">Telegram Bot</option>
                  <option value="webhook">Webhook HTTPS</option>
                  <option value="email">Email (SMTP)</option>
                </select>
              </div>
              <div className="space-y-1">
                <label htmlFor="notif-sev" className="block text-sm font-medium text-slate-700">
                  Minimal Severity
                </label>
                <select
                  id="notif-sev"
                  value={minSeverity}
                  onChange={(e) => setMinSeverity(e.target.value as NotificationMinSeverity)}
                  className="h-10 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                </select>
              </div>
            </div>

            {channelType === 'telegram' ? (
              <div className="grid gap-3 sm:grid-cols-2">
                <input
                  aria-label="Bot Token Telegram"
                  type="password"
                  value={botToken}
                  onChange={(e) => setBotToken(e.target.value)}
                  placeholder="Bot Token Telegram (dienkripsi)"
                  className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm"
                />
                <input
                  aria-label="Chat ID Telegram"
                  type="text"
                  value={chatId}
                  onChange={(e) => setChatId(e.target.value)}
                  placeholder="Chat ID tujuan"
                  className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm"
                />
              </div>
            ) : null}

            {channelType === 'webhook' ? (
              <div className="grid gap-3 sm:grid-cols-2">
                <input
                  aria-label="URL Webhook HTTPS"
                  type="url"
                  value={webhookUrl}
                  onChange={(e) => setWebhookUrl(e.target.value)}
                  placeholder="https://hooks.example.com/kedavra"
                  className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm"
                />
                <input
                  aria-label="Secret HMAC Webhook"
                  type="password"
                  value={webhookSecret}
                  onChange={(e) => setWebhookSecret(e.target.value)}
                  placeholder="Secret HMAC opsional (dienkripsi)"
                  className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm"
                />
              </div>
            ) : null}

            {channelType === 'email' ? (
              <div className="grid gap-3 sm:grid-cols-3">
                <input aria-label="SMTP Host" type="text" value={smtpHost} onChange={(e) => setSmtpHost(e.target.value)} placeholder="smtp.example.com" className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm" />
                <input aria-label="SMTP Port" type="number" value={smtpPort} onChange={(e) => setSmtpPort(e.target.value)} placeholder="587" className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm" />
                <input aria-label="SMTP Username" type="text" value={smtpUser} onChange={(e) => setSmtpUser(e.target.value)} placeholder="Username SMTP" className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm" />
                <input aria-label="SMTP Password" type="password" value={smtpPass} onChange={(e) => setSmtpPass(e.target.value)} placeholder="Password SMTP (dienkripsi)" className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm" />
                <input aria-label="Email Pengirim" type="email" value={fromEmail} onChange={(e) => setFromEmail(e.target.value)} placeholder="security@example.com" className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm" />
                <input aria-label="Email Penerima" type="email" value={toEmail} onChange={(e) => setToEmail(e.target.value)} placeholder="it@example.com" className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm" />
              </div>
            ) : null}

            <Button type="button" onClick={handleCreate} disabled={createMutation.isPending}>
              {createMutation.isPending ? 'Menyimpan...' : 'Simpan Channel'}
            </Button>

            {feedback ? (
              <p className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800" role="status">
                {feedback}
              </p>
            ) : null}
            {errorMsg ? (
              <p className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700" role="alert">
                {errorMsg}
              </p>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <h2 className="text-base font-semibold text-slate-950">Channel Terdaftar</h2>
          </CardHeader>
          <CardContent className="space-y-2">
            {channelsQuery.isLoading ? (
              <p className="text-sm text-slate-500">Memuat channel...</p>
            ) : (channelsQuery.data?.length ?? 0) === 0 ? (
              <p className="text-sm text-slate-500">Belum ada channel notifikasi.</p>
            ) : (
              channelsQuery.data?.map((ch) => (
                <div key={ch.id} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 p-3">
                  <div className="space-y-0.5">
                    <p className="text-sm font-medium text-slate-900">
                      {ch.name} · {ch.channel_type} · min {ch.min_severity} ·{' '}
                      <span className={ch.is_active ? 'text-emerald-700' : 'text-slate-500'}>
                        {ch.is_active ? 'Aktif' : 'Nonaktif'}
                      </span>
                    </p>
                    <p className="text-xs text-slate-500">
                      Ringkasan masked: {JSON.stringify(ch.summary)}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button type="button" variant="outline" size="sm" onClick={() => testMutation.mutate(ch.id)} disabled={testMutation.isPending}>
                      <Send className="mr-1 size-3.5" aria-hidden />
                      Tes
                    </Button>
                    <Button type="button" variant="outline" size="sm" onClick={() => toggleMutation.mutate({ id: ch.id, isActive: !ch.is_active })}>
                      {ch.is_active ? 'Nonaktifkan' : 'Aktifkan'}
                    </Button>
                    <Button type="button" variant="outline" size="sm" aria-label={`Hapus channel ${ch.name}`} onClick={() => deleteMutation.mutate(ch.id)}>
                      <Trash2 className="size-4 text-rose-600" aria-hidden />
                    </Button>
                  </div>
                </div>
              ))
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <h2 className="text-base font-semibold text-slate-950">Riwayat Pengiriman Alert</h2>
          </CardHeader>
          <CardContent className="space-y-2">
            {(deliveriesQuery.data?.length ?? 0) === 0 ? (
              <p className="text-sm text-slate-500">Belum ada riwayat pengiriman alert.</p>
            ) : (
              deliveriesQuery.data?.map((d) => (
                <div key={d.id} className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
                  <p className="font-medium text-slate-900">
                    {d.channel_name} ({d.channel_type}) · status: {d.status} · percobaan: {d.attempt_count}
                  </p>
                  {d.last_error ? <p className="mt-1 text-rose-700">{d.last_error}</p> : null}
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>
    </AppShell>
  )
}
