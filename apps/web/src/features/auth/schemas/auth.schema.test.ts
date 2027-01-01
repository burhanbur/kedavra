import { describe, expect, it } from 'vitest'
import { authResponseSchema, loginFormSchema } from './auth.schema'

describe('loginFormSchema', () => {
  it('trims a valid identifier', () => {
    const result = loginFormSchema.parse({
      identifier: '  developer@example.com  ',
      password: 'secret-password',
    })

    expect(result.identifier).toBe('developer@example.com')
  })

  it('rejects empty credentials', () => {
    const result = loginFormSchema.safeParse({ identifier: ' ', password: '' })

    expect(result.success).toBe(false)
  })
})

describe('authResponseSchema', () => {
  it('accepts the Go Fiber backend authentication contract', () => {
    const result = authResponseSchema.safeParse({
      success: true,
      message: 'Login berhasil.',
      request_id: 'req-123',
      data: {
        user: {
          id: '8b5cc5c2-267b-4e5f-a9aa-f6abc550c820',
          username: 'starter',
          name: 'Starter User',
          email: 'starter@example.com',
          created_at: '2026-01-01T00:00:00Z',
          updated_at: '2026-01-01T00:00:00Z',
        },
        tokens: {
          access_token: 'access-jwt',
          refresh_token: 'refresh-jwt',
          token_type: 'Bearer',
          access_expires_at: '2026-01-01T00:15:00Z',
          refresh_expires_at: '2026-01-08T00:00:00Z',
        },
      },
    })

    expect(result.success).toBe(true)
  })
})
