import { z } from 'zod'

export const VERIFICATION_METHODS = [
  'dns_txt',
  'http_well_known',
  'meta_tag',
] as const

export const VERIFICATION_RECORD_STATUSES = [
  'pending',
  'verified',
  'failed',
  'expired',
] as const

export const VERIFICATION_METHOD_OPTIONS = [
  {
    value: 'dns_txt',
    label: 'DNS TXT Record',
    description:
      'Direkomendasikan untuk domain utama. Tambahkan 1 record TXT di panel DNS kamu.',
  },
  {
    value: 'http_well_known',
    label: 'File .well-known',
    description:
      'Upload file teks kecil ke folder /.well-known/ di root website kamu.',
  },
  {
    value: 'meta_tag',
    label: 'Tag Meta HTML',
    description:
      'Tempel satu baris tag <meta> di dalam bagian <head> halaman utama.',
  },
] as const

export const verificationInstructionsSchema = z.object({
  dns_record_name: z.string().optional(),
  dns_record_value: z.string().optional(),
  file_url: z.string().optional(),
  file_content: z.string().optional(),
  meta_tag_url: z.string().optional(),
  meta_tag_html: z.string().optional(),
})

export const verificationSchema = z.object({
  id: z.string().uuid(),
  asset_id: z.string().uuid(),
  method: z.enum(VERIFICATION_METHODS),
  status: z.enum(VERIFICATION_RECORD_STATUSES),
  last_error: z.string().nullable(),
  expires_at: z.string().datetime({ offset: true }),
  verified_at: z.string().datetime({ offset: true }).nullable(),
  created_at: z.string().datetime({ offset: true }),
})

export const verificationChallengeSchema = verificationSchema.extend({
  token: z.string().min(1),
  instructions: verificationInstructionsSchema,
})

export const verificationEnvelopeSchema = z.object({
  success: z.literal(true),
  message: z.string(),
  data: verificationSchema,
})

export const verificationChallengeEnvelopeSchema = z.object({
  success: z.literal(true),
  message: z.string(),
  data: verificationChallengeSchema,
})

export const verificationListEnvelopeSchema = z.object({
  success: z.literal(true),
  message: z.string(),
  data: z.array(verificationSchema),
})

export type VerificationMethod = (typeof VERIFICATION_METHODS)[number]
export type VerificationRecordStatus =
  (typeof VERIFICATION_RECORD_STATUSES)[number]
export type VerificationRecord = z.infer<typeof verificationSchema>
export type VerificationChallenge = z.infer<typeof verificationChallengeSchema>
