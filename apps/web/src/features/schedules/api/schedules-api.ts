import { apiClient } from '@/lib/api-client'

export type ScheduleProfile = 'passive' | 'safe' | 'standard'

export interface ScanSchedule {
  id: string
  asset_id: string
  cron_expr: string
  profile: ScheduleProfile
  is_enabled: boolean
  next_run_at: string | null
  last_run_at: string | null
  created_by: string | null
  created_at: string
  updated_at: string
}

export interface CreateSchedulePayload {
  cron_expr: string
  profile: ScheduleProfile
  is_enabled: boolean
}

export interface UpdateSchedulePayload {
  cron_expr?: string
  profile?: ScheduleProfile
  is_enabled?: boolean
}

interface Envelope<T> {
  data: T
}

export const schedulesApi = {
  async list(assetId: string): Promise<ScanSchedule[]> {
    const { data } = await apiClient.get<Envelope<{ items: ScanSchedule[] }>>(
      `/assets/${assetId}/schedules`,
    )
    return data.data.items
  },
  async create(assetId: string, payload: CreateSchedulePayload): Promise<ScanSchedule> {
    const { data } = await apiClient.post<Envelope<ScanSchedule>>(
      `/assets/${assetId}/schedules`,
      payload,
    )
    return data.data
  },
  async update(
    assetId: string,
    scheduleId: string,
    payload: UpdateSchedulePayload,
  ): Promise<ScanSchedule> {
    const { data } = await apiClient.patch<Envelope<ScanSchedule>>(
      `/assets/${assetId}/schedules/${scheduleId}`,
      payload,
    )
    return data.data
  },
  async remove(assetId: string, scheduleId: string): Promise<void> {
    await apiClient.delete(`/assets/${assetId}/schedules/${scheduleId}`)
  },
}
