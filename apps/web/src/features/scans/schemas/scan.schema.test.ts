import { describe, expect, it } from 'vitest'
import {
  getCheckLabel,
  scanRunSchema,
} from '@/features/scans/schemas/scan.schema'

describe('scan schema', () => {
  it('parses a valid scan run payload with checks', () => {
    const parsed = scanRunSchema.parse({
      id: '01950000-0000-7000-8000-000000000001',
      asset_id: '01950000-0000-7000-8000-000000000002',
      mode: 'black_box',
      profile: 'safe',
      status: 'completed',
      target_url: 'http://127.0.0.1:8090/judol-keyword',
      health_score: 75,
      critical_count: 1,
      high_count: 0,
      medium_count: 0,
      low_count: 0,
      info_count: 0,
      created_at: '2027-01-01T12:00:00Z',
      checks: [
        {
          id: '01950000-0000-7000-8000-000000000003',
          check_key: 'judol_content',
          status: 'failed',
          duration_ms: 15,
          summary: 'Terdeteksi kuat konten judol/spam.',
          details: { score: 235 },
          created_at: '2027-01-01T12:00:01Z',
        },
      ],
    })
    expect(parsed.health_score).toBe(75)
    expect(getCheckLabel('judol_content')).toBe('Deteksi Konten Judol & Spam')
  })
})
