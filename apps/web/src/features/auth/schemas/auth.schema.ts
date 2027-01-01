import { z } from 'zod'

export const authUserSchema = z.object({
  id: z.string().uuid(),
  username: z.string().min(1),
  name: z.string().min(1),
  email: z.string().email(),
  created_at: z.string().optional(),
  updated_at: z.string().optional(),
})

export const authTokensSchema = z.object({
  token_type: z.literal('Bearer'),
  access_token: z.string().min(1),
  access_expires_at: z.string(),
  refresh_token: z.string().min(1),
  refresh_expires_at: z.string(),
})

export const authLoginDataSchema = z.object({
  user: authUserSchema,
  tokens: authTokensSchema,
})

export const authResponseSchema = z.object({
  success: z.literal(true),
  message: z.string(),
  request_id: z.string().optional(),
  data: authLoginDataSchema,
})

export const authRefreshResponseSchema = z.object({
  success: z.literal(true),
  message: z.string(),
  request_id: z.string().optional(),
  data: authTokensSchema,
})

export const authMeResponseSchema = z.object({
  success: z.literal(true),
  message: z.string(),
  request_id: z.string().optional(),
  data: authUserSchema,
})

export const loginFormSchema = z.object({
  identifier: z.string().trim().min(1, 'Enter your username or email.'),
  password: z.string().min(1, 'Enter your password.').max(128),
})

export type AuthUser = z.infer<typeof authUserSchema>
export type AuthTokens = z.infer<typeof authTokensSchema>
export interface AuthPayload {
  user: AuthUser
  access_token: string
  refresh_token: string
  token_type: 'Bearer'
  expires_at: string
  refresh_expires_at: string
}
export type LoginFormInput = z.infer<typeof loginFormSchema>
