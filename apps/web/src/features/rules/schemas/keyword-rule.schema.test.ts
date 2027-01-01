import { describe, expect, it } from 'vitest'
import { keywordRuleFormSchema } from '@/features/rules/schemas/keyword-rule.schema'
import { createBaselineSchema } from '@/features/baselines/schemas/baseline.schema'

describe('keyword rule and baseline schemas', () => {
  it('validates keyword rule weight and minimum length', () => {
    expect(
      keywordRuleFormSchema.safeParse({
        keyword: 'slot\\S+gacor',
        match_type: 'regex',
        category: 'slot',
        weight: 85,
        is_active: true,
      }).success,
    ).toBe(true)

    expect(
      keywordRuleFormSchema.safeParse({
        keyword: 'a',
        match_type: 'word',
        category: 'judol',
        weight: 10,
        is_active: true,
      }).success,
    ).toBe(false)

    expect(
      keywordRuleFormSchema.safeParse({
        keyword: 'slot gacor',
        match_type: 'substring',
        category: 'slot',
        weight: 150,
        is_active: true,
      }).success,
    ).toBe(false)
  })

  it('rejects invalid baseline page_path and hash', () => {
    const validHash = 'a'.repeat(64)
    expect(
      createBaselineSchema.safeParse({
        page_path: '/home?tok=secret',
        content_hash: validHash,
      }).success,
    ).toBe(false)
    expect(
      createBaselineSchema.safeParse({
        page_path: '/',
        content_hash: 'short',
      }).success,
    ).toBe(false)
    expect(
      createBaselineSchema.safeParse({
        page_path: '/a%2Fb',
        content_hash: validHash,
      }).success,
    ).toBe(true)
  })
})
