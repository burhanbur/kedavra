import { apiClient } from '@/lib/api-client'

export type NotificationChannelType = 'telegram' | 'email' | 'webhook'
export type NotificationMinSeverity = 'critical' | 'high' | 'medium'

export interface NotificationChannel {
  id: string
  name: string
  channel_type: NotificationChannelType
  min_severity: NotificationMinSeverity
  is_active: boolean
  summary: Record<string, unknown>
  created_by: string | null
  created_at: string
  updated_at: string
}

export interface NotificationDelivery {
  id: string
  channel_id: string
  channel_name: string
  channel_type: NotificationChannelType
  scan_run_id: string
  status: 'pending' | 'sent' | 'failed'
  attempt_count: number
  last_error: string | null
  sent_at: string | null
  created_at: string
}

export interface CreateNotificationChannelPayload {
  name: string
  channel_type: NotificationChannelType
  min_severity: NotificationMinSeverity
  is_active: boolean
  config: {
    bot_token?: string
    chat_id?: string
    smtp_host?: string
    smtp_port?: number
    username?: string
    password?: string
    from_email?: string
    to_email?: string
    url?: string
    secret_header?: string
  }
}

interface Envelope<T> {
  data: T
}

export const notificationsApi = {
  async listChannels(): Promise<NotificationChannel[]> {
    const { data } = await apiClient.get<Envelope<{ items: NotificationChannel[] }>>(
      '/notifications/channels',
    )
    return data.data.items
  },
  async createChannel(payload: CreateNotificationChannelPayload): Promise<NotificationChannel> {
    const { data } = await apiClient.post<Envelope<NotificationChannel>>(
      '/notifications/channels',
      payload,
    )
    return data.data
  },
  async toggleChannel(id: string, isActive: boolean): Promise<NotificationChannel> {
    const { data } = await apiClient.patch<Envelope<NotificationChannel>>(
      `/notifications/channels/${id}`,
      { is_active: isActive },
    )
    return data.data
  },
  async deleteChannel(id: string): Promise<void> {
    await apiClient.delete(`/notifications/channels/${id}`)
  },
  async testChannel(id: string): Promise<void> {
    await apiClient.post(`/notifications/channels/${id}/test`)
  },
  async listDeliveries(): Promise<NotificationDelivery[]> {
    const { data } = await apiClient.get<Envelope<{ items: NotificationDelivery[] }>>(
      '/notifications/deliveries',
    )
    return data.data.items
  },
}
