import { z } from 'zod'
import { paginationMetaSchema } from '@/features/assets/schemas/asset.schema'

export const KEYWORD_MATCH_TYPES = ['substring', 'word', 'regex'] as const
export const KEYWORD_CATEGORIES = [
  'judol',
  'slot',
  'togel',
  'spam',
  'phishing',
] as const

export type KeywordMatchType = (typeof KEYWORD_MATCH_TYPES)[number]
export type KeywordCategory = (typeof KEYWORD_CATEGORIES)[number]

export const keywordRuleSchema = z.object({
  id: z.string(),
  keyword: z.string(),
  match_type: z.enum(KEYWORD_MATCH_TYPES),
  category: z.enum(KEYWORD_CATEGORIES),
  weight: z.number().int().min(1).max(100),
  is_active: z.boolean(),
  created_by: z.string().nullable().optional(),
  created_at: z.string(),
  updated_at: z.string(),
})

export const keywordRuleEnvelopeSchema = z.object({
  data: keywordRuleSchema,
})

export const keywordRuleListEnvelopeSchema = z.object({
  data: z.array(keywordRuleSchema),
  meta: paginationMetaSchema,
})

export const keywordRuleFormSchema = z.object({
  keyword: z
    .string()
    .trim()
    .min(2, 'Keyword minimal 2 karakter.')
    .max(150, 'Keyword maksimal 150 karakter.'),
  match_type: z.enum(KEYWORD_MATCH_TYPES),
  category: z.enum(KEYWORD_CATEGORIES),
  weight: z
    .number()
    .int('Bobot harus bilangan bulat.')
    .min(1, 'Bobot minimal 1.')
    .max(100, 'Bobot maksimal 100.'),
  is_active: z.boolean(),
})

export type KeywordRule = z.infer<typeof keywordRuleSchema>
export type KeywordRuleFormValues = z.infer<typeof keywordRuleFormSchema>

export const KEYWORD_CATEGORY_LABELS: Record<KeywordCategory, string> = {
  judol: 'Judol',
  slot: 'Slot',
  togel: 'Togel',
  spam: 'SEO Spam',
  phishing: 'Phishing',
}

export const KEYWORD_MATCH_LABELS: Record<KeywordMatchType, string> = {
  substring: 'Frasa / Substring',
  word: 'Kata Utuh',
  regex: 'Regex Aman',
}
