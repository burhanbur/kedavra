import { describe, expect, it } from 'vitest'
import { assetFormSchema, toAssetPayload } from './asset.schema'

describe('assetFormSchema', () => {
  it('accepts valid website input with stack and proxy presets', () => {
    const result = assetFormSchema.safeParse({
      name: 'Portal Akademik',
      base_url: 'https://portal.kampus.ac.id',
      environment: 'production',
      app_stack: 'laravel',
      proxy_type: 'haproxy',
      criticality: 'high',
      tagsText: 'Akademik, laravel, akademik',
      notes: 'Aplikasi utama kampus',
    })
    expect(result.success).toBe(true)
    if (result.success) {
      expect(toAssetPayload(result.data)).toEqual({
        name: 'Portal Akademik',
        base_url: 'https://portal.kampus.ac.id',
        environment: 'production',
        app_stack: 'laravel',
        proxy_type: 'haproxy',
        criticality: 'high',
        tags: ['akademik', 'laravel'],
        notes: 'Aplikasi utama kampus',
      })
    }
  })

  it('rejects credentials, query strings, and non-http schemes in URL', () => {
    for (const badUrl of [
      'https://user:pass@kampus.ac.id',
      'ftp://kampus.ac.id',
      'https://kampus.ac.id?foo=bar',
      'https://kampus.ac.id#section',
    ]) {
      const res = assetFormSchema.safeParse({
        name: 'Test',
        base_url: badUrl,
        environment: 'staging',
        app_stack: 'ojs',
        proxy_type: 'nginx',
        criticality: 'medium',
        tagsText: '',
        notes: '',
      })
      expect(res.success).toBe(false)
    }
  })
})
