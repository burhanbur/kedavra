import { useState, type FormEvent } from 'react'
import { useNavigate } from '@tanstack/react-router'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import { AppShell } from '@/components/layout/app-shell'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import {
  useCreateKeywordRule,
  useDeleteKeywordRule,
  useKeywordRules,
  useUpdateKeywordRule,
} from '@/features/rules/hooks/use-keyword-rules'
import {
  KEYWORD_CATEGORIES,
  KEYWORD_CATEGORY_LABELS,
  KEYWORD_MATCH_LABELS,
  KEYWORD_MATCH_TYPES,
  keywordRuleFormSchema,
  type KeywordCategory,
  type KeywordMatchType,
  type KeywordRule,
} from '@/features/rules/schemas/keyword-rule.schema'
import { normalizeApiError } from '@/lib/api-error'

export function KeywordRulesPage() {
  const navigate = useNavigate()
  const [filterCategory, setFilterCategory] = useState<KeywordCategory | ''>('')
  const [filterMatch, setFilterMatch] = useState<KeywordMatchType | ''>('')
  const [search, setSearch] = useState('')

  const [editingId, setEditingId] = useState<string | null>(null)
  const [keyword, setKeyword] = useState('')
  const [matchType, setMatchType] = useState<KeywordMatchType>('substring')
  const [category, setCategory] = useState<KeywordCategory>('judol')
  const [weight, setWeight] = useState('70')
  const [isActive, setIsActive] = useState(true)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const query = useKeywordRules({
    category: filterCategory,
    match_type: filterMatch,
    search,
    page: 1,
    per_page: 100,
  })
  const createMutation = useCreateKeywordRule()
  const updateMutation = useUpdateKeywordRule()
  const deleteMutation = useDeleteKeywordRule()

  function resetForm() {
    setEditingId(null)
    setKeyword('')
    setMatchType('substring')
    setCategory('judol')
    setWeight('70')
    setIsActive(true)
    setErrorMsg(null)
  }

  function startEdit(rule: KeywordRule) {
    setEditingId(rule.id)
    setKeyword(rule.keyword)
    setMatchType(rule.match_type)
    setCategory(rule.category)
    setWeight(String(rule.weight))
    setIsActive(rule.is_active)
    setErrorMsg(null)
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    setErrorMsg(null)
    const parsed = keywordRuleFormSchema.safeParse({
      keyword,
      match_type: matchType,
      category,
      weight: Number.parseInt(weight, 10),
      is_active: isActive,
    })
    if (!parsed.success) {
      setErrorMsg(parsed.error.issues[0]?.message ?? 'Input tidak valid.')
      return
    }
    try {
      if (editingId) {
        await updateMutation.mutateAsync({ id: editingId, payload: parsed.data })
      } else {
        await createMutation.mutateAsync(parsed.data)
      }
      resetForm()
    } catch (error) {
      setErrorMsg(normalizeApiError(error).message)
    }
  }

  async function handleToggleActive(rule: KeywordRule) {
    setErrorMsg(null)
    try {
      await updateMutation.mutateAsync({
        id: rule.id,
        payload: { is_active: !rule.is_active },
      })
    } catch (error) {
      setErrorMsg(normalizeApiError(error).message)
    }
  }

  async function handleDelete(rule: KeywordRule) {
    if (!window.confirm(`Hapus aturan keyword "${rule.keyword}"?`)) {
      return
    }
    setErrorMsg(null)
    try {
      await deleteMutation.mutateAsync(rule.id)
    } catch (error) {
      setErrorMsg(normalizeApiError(error).message)
    }
  }

  const items = query.data?.items ?? []

  return (
    <AppShell onLogout={() => void navigate({ to: '/login', replace: true })}>
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-950">
            Kamus Keyword Anti-Judol
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Kelola frasa, kata utuh, atau pola regex aman berbobot 1–100 untuk
            mendeteksi sisipan judol, slot, togel, spam, dan phishing.
          </p>
        </div>

        <Card>
          <CardHeader>
            <h2 className="text-base font-semibold text-slate-950">
              {editingId ? 'Ubah Aturan Keyword' : 'Tambah Aturan Keyword'}
            </h2>
          </CardHeader>
          <CardContent>
            <form
              onSubmit={(e) => void handleSubmit(e)}
              className="grid gap-3 sm:grid-cols-2 lg:grid-cols-6"
            >
              <div className="lg:col-span-2">
                <Input
                  aria-label="Kata kunci atau pola regex"
                  placeholder="Contoh: slot gacor atau slot\S+gacor"
                  value={keyword}
                  onChange={(e) => setKeyword(e.target.value)}
                  required
                />
              </div>
              <select
                aria-label="Tipe pencocokan"
                value={matchType}
                onChange={(e) =>
                  setMatchType(e.target.value as KeywordMatchType)
                }
                className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900"
              >
                {KEYWORD_MATCH_TYPES.map((m) => (
                  <option key={m} value={m}>
                    {KEYWORD_MATCH_LABELS[m]}
                  </option>
                ))}
              </select>
              <select
                aria-label="Kategori keyword"
                value={category}
                onChange={(e) => setCategory(e.target.value as KeywordCategory)}
                className="h-10 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-900"
              >
                {KEYWORD_CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {KEYWORD_CATEGORY_LABELS[c]}
                  </option>
                ))}
              </select>
              <Input
                aria-label="Bobot 1 sampai 100"
                type="number"
                min={1}
                max={100}
                value={weight}
                onChange={(e) => setWeight(e.target.value)}
              />
              <div className="flex items-center gap-2">
                <Button
                  type="submit"
                  size="sm"
                  disabled={
                    createMutation.isPending || updateMutation.isPending
                  }
                >
                  <Plus className="mr-1 size-4" aria-hidden />
                  {editingId ? 'Simpan' : 'Tambah'}
                </Button>
                {editingId ? (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={resetForm}
                  >
                    Batal
                  </Button>
                ) : null}
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-600 sm:col-span-2">
                <input
                  type="checkbox"
                  checked={isActive}
                  onChange={(e) => setIsActive(e.target.checked)}
                />
                Aturan aktif digunakan saat scan
              </label>
            </form>
            {errorMsg ? (
              <p
                className="mt-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700"
                role="alert"
              >
                {errorMsg}
              </p>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <h2 className="text-base font-semibold text-slate-950">
              Daftar Aturan ({items.length})
            </h2>
            <div className="flex flex-wrap gap-2">
              <Input
                aria-label="Cari keyword"
                placeholder="Cari..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="h-9 w-44"
              />
              <select
                aria-label="Filter kategori keyword"
                value={filterCategory}
                onChange={(e) =>
                  setFilterCategory(e.target.value as KeywordCategory | '')
                }
                className="h-9 rounded-lg border border-slate-300 bg-white px-2 text-sm text-slate-900"
              >
                <option value="">Semua Kategori</option>
                {KEYWORD_CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {KEYWORD_CATEGORY_LABELS[c]}
                  </option>
                ))}
              </select>
              <select
                aria-label="Filter tipe pencocokan"
                value={filterMatch}
                onChange={(e) =>
                  setFilterMatch(e.target.value as KeywordMatchType | '')
                }
                className="h-9 rounded-lg border border-slate-300 bg-white px-2 text-sm text-slate-900"
              >
                <option value="">Semua Tipe</option>
                {KEYWORD_MATCH_TYPES.map((m) => (
                  <option key={m} value={m}>
                    {KEYWORD_MATCH_LABELS[m]}
                  </option>
                ))}
              </select>
            </div>
          </CardHeader>
          <CardContent>
            {query.isLoading ? (
              <p className="text-sm text-slate-500">Memuat kamus keyword...</p>
            ) : query.isError ? (
              <p className="text-sm text-rose-600" role="alert">
                Gagal memuat kamus keyword (pastikan Anda memiliki izin
                rules.read).
              </p>
            ) : items.length === 0 ? (
              <p className="py-6 text-center text-sm text-slate-500">
                Belum ada aturan keyword yang cocok.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-200 text-xs uppercase text-slate-500">
                    <tr>
                      <th className="px-3 py-2">Keyword / Pola</th>
                      <th className="px-3 py-2">Tipe</th>
                      <th className="px-3 py-2">Kategori</th>
                      <th className="px-3 py-2">Bobot</th>
                      <th className="px-3 py-2">Status</th>
                      <th className="px-3 py-2">Aksi</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {items.map((rule) => (
                      <tr key={rule.id} className="hover:bg-slate-50">
                        <td className="px-3 py-2 font-mono text-xs text-slate-900">
                          {rule.keyword}
                        </td>
                        <td className="px-3 py-2 text-slate-700">
                          {KEYWORD_MATCH_LABELS[rule.match_type]}
                        </td>
                        <td className="px-3 py-2 text-slate-700">
                          {KEYWORD_CATEGORY_LABELS[rule.category]}
                        </td>
                        <td className="px-3 py-2 font-semibold text-slate-900">
                          {rule.weight}
                        </td>
                        <td className="px-3 py-2">
                          <button
                            type="button"
                            onClick={() => void handleToggleActive(rule)}
                            className={
                              rule.is_active
                                ? 'rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 text-xs font-medium text-emerald-700'
                                : 'rounded-full border border-slate-200 bg-slate-100 px-2.5 py-0.5 text-xs text-slate-600'
                            }
                          >
                            {rule.is_active ? 'Aktif' : 'Nonaktif'}
                          </button>
                        </td>
                        <td className="px-3 py-2">
                          <div className="flex gap-1.5">
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() => startEdit(rule)}
                              aria-label={`Ubah ${rule.keyword}`}
                            >
                              <Pencil className="size-3.5" aria-hidden />
                            </Button>
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              onClick={() => void handleDelete(rule)}
                              aria-label={`Hapus ${rule.keyword}`}
                            >
                              <Trash2 className="size-3.5" aria-hidden />
                            </Button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </AppShell>
  )
}
