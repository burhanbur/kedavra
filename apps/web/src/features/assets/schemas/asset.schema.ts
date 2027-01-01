import { z } from 'zod'

export const ASSET_ENVIRONMENTS = [
  'production',
  'staging',
  'development',
  'lab',
] as const

export const ASSET_STACKS = [
  'laravel',
  'go_fiber',
  'react',
  'wordpress',
  'ojs',
  'codeigniter3',
  'express',
  'other',
] as const

export const PROXY_TYPES = [
  'none',
  'nginx',
  'apache2',
  'haproxy',
  'cloudflare',
  'other',
] as const

export const CRITICALITY_LEVELS = ['low', 'medium', 'high', 'critical'] as const

export const VERIFICATION_STATUSES = [
  'unverified',
  'pending',
  'verified',
  'failed',
] as const

export const ENVIRONMENT_OPTIONS = [
  { value: 'production', label: 'Production' },
  { value: 'staging', label: 'Staging' },
  { value: 'development', label: 'Development' },
  { value: 'lab', label: 'Lab (Lokal)' },
] as const

export const APP_STACK_OPTIONS = [
  { value: 'laravel', label: 'Laravel' },
  { value: 'go_fiber', label: 'Go Fiber' },
  { value: 'react', label: 'React' },
  { value: 'wordpress', label: 'WordPress' },
  { value: 'ojs', label: 'OJS (Open Journal Systems)' },
  { value: 'codeigniter3', label: 'CodeIgniter 3' },
  { value: 'express', label: 'Express.js' },
  { value: 'other', label: 'Lainnya' },
] as const

export const PROXY_TYPE_OPTIONS = [
  { value: 'none', label: 'Tanpa Proxy / Langsung' },
  { value: 'nginx', label: 'Nginx' },
  { value: 'apache2', label: 'Apache2' },
  { value: 'haproxy', label: 'HAProxy' },
  { value: 'cloudflare', label: 'Cloudflare' },
  { value: 'other', label: 'Lainnya' },
] as const

export const CRITICALITY_OPTIONS = [
  { value: 'low', label: 'Rendah' },
  { value: 'medium', label: 'Sedang' },
  { value: 'high', label: 'Tinggi' },
  { value: 'critical', label: 'Kritis' },
] as const

export const assetSchema = z.object({
  id: z.string().uuid(),
  name: z.string().min(1),
  base_url: z.string().url(),
  hostname: z.string().min(1),
  environment: z.enum(ASSET_ENVIRONMENTS),
  app_stack: z.enum(ASSET_STACKS),
  proxy_type: z.enum(PROXY_TYPES),
  criticality: z.enum(CRITICALITY_LEVELS),
  verification_status: z.enum(VERIFICATION_STATUSES),
  verified_at: z.string().datetime({ offset: true }).nullable(),
  owner_id: z.string().uuid(),
  active_scan_approved_by: z.string().uuid().nullable(),
  active_scan_approved_at: z.string().datetime({ offset: true }).nullable(),
  health_score: z.number().int().min(0).max(100).nullable(),
  last_scan_at: z.string().datetime({ offset: true }).nullable(),
  tags: z.array(z.string()),
  notes: z.string().nullable(),
  created_at: z.string().datetime({ offset: true }),
  updated_at: z.string().datetime({ offset: true }),
})

export const paginationMetaSchema = z.object({
  page: z.number().int().min(1),
  per_page: z.number().int().min(1),
  total: z.number().int().min(0),
  total_pages: z.number().int().min(0),
})

export const assetEnvelopeSchema = z.object({
  success: z.literal(true),
  message: z.string(),
  data: assetSchema,
})

export const assetListEnvelopeSchema = z.object({
  success: z.literal(true),
  message: z.string(),
  data: z.array(assetSchema),
  meta: paginationMetaSchema,
})

function isValidHttpBaseUrl(raw: string): boolean {
  if (/\s/.test(raw) || raw.includes('?') || raw.includes('#')) {
    return false
  }
  try {
    const parsed = new URL(raw)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false
    }
    if (parsed.username !== '' || parsed.password !== '') {
      return false
    }
    return parsed.hostname.length > 0
  } catch {
    return false
  }
}

export const assetFormSchema = z.object({
  name: z
    .string()
    .trim()
    .min(1, 'Nama website wajib diisi.')
    .max(150, 'Nama website maksimal 150 karakter.'),
  base_url: z
    .string()
    .trim()
    .min(1, 'URL website wajib diisi.')
    .max(512, 'URL website maksimal 512 karakter.')
    .refine(
      isValidHttpBaseUrl,
      'Gunakan URL http/https yang valid tanpa kredensial, query string, atau fragment.',
    ),
  environment: z.enum(ASSET_ENVIRONMENTS),
  app_stack: z.enum(ASSET_STACKS),
  proxy_type: z.enum(PROXY_TYPES),
  criticality: z.enum(CRITICALITY_LEVELS),
  tagsText: z.string().max(1000, 'Daftar tag terlalu panjang.'),
  notes: z.string().max(2000, 'Catatan maksimal 2000 karakter.'),
})

export type Asset = z.infer<typeof assetSchema>
export type AssetEnvironment = (typeof ASSET_ENVIRONMENTS)[number]
export type AppStack = (typeof ASSET_STACKS)[number]
export type ProxyType = (typeof PROXY_TYPES)[number]
export type CriticalityLevel = (typeof CRITICALITY_LEVELS)[number]
export type VerificationStatus = (typeof VERIFICATION_STATUSES)[number]
export type AssetFormInput = z.infer<typeof assetFormSchema>
export type PaginationMeta = z.infer<typeof paginationMetaSchema>

export interface AssetPayload {
  name: string
  base_url: string
  environment: AssetEnvironment
  app_stack: AppStack
  proxy_type: ProxyType
  criticality: CriticalityLevel
  tags: string[]
  notes: string | null
}

export function parseTagsText(raw: string): string[] {
  const unique = new Set<string>()
  for (const part of raw.split(',')) {
    const tag = part.trim().toLowerCase()
    if (tag.length > 0) {
      unique.add(tag)
    }
  }
  return Array.from(unique).slice(0, 20)
}

export function toAssetPayload(input: AssetFormInput): AssetPayload {
  const notes = input.notes.trim()
  return {
    name: input.name.trim(),
    base_url: input.base_url.trim(),
    environment: input.environment,
    app_stack: input.app_stack,
    proxy_type: input.proxy_type,
    criticality: input.criticality,
    tags: parseTagsText(input.tagsText),
    notes: notes.length > 0 ? notes : null,
  }
}

export function getOptionLabel(
  options: ReadonlyArray<{ value: string; label: string }>,
  value: string,
): string {
  return options.find((opt) => opt.value === value)?.label ?? value
}
