import axios from 'axios'
import { env } from '@/config/env'
import {
  authMeResponseSchema,
  authRefreshResponseSchema,
  authResponseSchema,
  type AuthPayload,
  type AuthTokens,
  type AuthUser,
  type LoginFormInput,
} from '@/features/auth/schemas/auth.schema'

const authClient = axios.create({
  baseURL: env.apiBaseUrl,
  timeout: 15_000,
  headers: { Accept: 'application/json' },
})

function toAuthPayload(user: AuthUser, tokens: AuthTokens): AuthPayload {
  return {
    user,
    access_token: tokens.access_token,
    refresh_token: tokens.refresh_token,
    token_type: tokens.token_type,
    expires_at: tokens.access_expires_at,
    refresh_expires_at: tokens.refresh_expires_at,
  }
}

export async function loginRequest(input: LoginFormInput): Promise<AuthPayload> {
  const login = input.identifier.trim().toLowerCase()
  const response = await authClient.post('/auth/login', {
    login,
    password: input.password,
  })
  const parsed = authResponseSchema.parse(response.data).data
  return toAuthPayload(parsed.user, parsed.tokens)
}

export async function refreshRequest(refreshToken: string): Promise<AuthPayload> {
  const refreshRes = await authClient.post('/auth/refresh', {
    refresh_token: refreshToken,
  })
  const tokens = authRefreshResponseSchema.parse(refreshRes.data).data
  const meRes = await authClient.get('/auth/me', {
    headers: { Authorization: `Bearer ${tokens.access_token}` },
  })
  const user = authMeResponseSchema.parse(meRes.data).data
  return toAuthPayload(user, tokens)
}

export async function logoutRequest(accessToken: string) {
  await authClient.post('/auth/logout', undefined, {
    headers: { Authorization: `Bearer ${accessToken}` },
  })
}
