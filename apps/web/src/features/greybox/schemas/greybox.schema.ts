import { z } from 'zod'

export const GREYBOX_AUTH_TYPES = [
  'bearer_token',
  'cookie',
  'custom_header',
] as const

export type GreyboxAuthType = (typeof GREYBOX_AUTH_TYPES)[number]

export const greyboxProfileSchema = z.object({
  id: z.string(),
  asset_id: z.string(),
  bound_origin: z.string().optional(),
  name: z.string(),
  auth_type: z.enum(GREYBOX_AUTH_TYPES),
  role_label: z.string(),
  is_active: z.boolean(),
  expires_at: z.string(),
  is_expired: z.boolean(),
  secret_configured: z.boolean(),
  secret_mask: z.string(),
  created_by: z.string().nullable().optional(),
  created_at: z.string(),
  updated_at: z.string(),
})

export const greyboxProfileListEnvelopeSchema = z.object({
  data: z.array(greyboxProfileSchema),
})

export const greyboxProfileEnvelopeSchema = z.object({
  data: greyboxProfileSchema,
})

export type GreyboxProfile = z.infer<typeof greyboxProfileSchema>

export const GREYBOX_AUTH_TYPE_LABELS: Record<GreyboxAuthType, string> = {
  bearer_token: 'Bearer Token',
  cookie: 'Cookie Sesi',
  custom_header: 'Custom Header',
}
