import { zodResolver } from '@hookform/resolvers/zod'
import { useForm } from 'react-hook-form'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  APP_STACK_OPTIONS,
  CRITICALITY_OPTIONS,
  ENVIRONMENT_OPTIONS,
  PROXY_TYPE_OPTIONS,
  assetFormSchema,
  toAssetPayload,
  type Asset,
  type AssetFormInput,
  type AssetPayload,
} from '@/features/assets/schemas/asset.schema'

interface AssetFormProps {
  readonly initialAsset?: Asset
  readonly submitLabel: string
  readonly isSubmitting: boolean
  readonly errorMessage?: string | null
  readonly onSubmit: (payload: AssetPayload) => Promise<void> | void
  readonly onCancel: () => void
}

const selectClassName =
  'flex h-10 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-950 shadow-sm outline-none focus-visible:border-indigo-500 focus-visible:ring-2 focus-visible:ring-indigo-500/20 disabled:cursor-not-allowed disabled:opacity-50'

export function AssetForm({
  initialAsset,
  submitLabel,
  isSubmitting,
  errorMessage,
  onSubmit,
  onCancel,
}: AssetFormProps) {
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<AssetFormInput>({
    resolver: zodResolver(assetFormSchema),
    defaultValues: {
      name: initialAsset?.name ?? '',
      base_url: initialAsset?.base_url ?? '',
      environment: initialAsset?.environment ?? 'production',
      app_stack: initialAsset?.app_stack ?? 'laravel',
      proxy_type: initialAsset?.proxy_type ?? 'nginx',
      criticality: initialAsset?.criticality ?? 'medium',
      tagsText: initialAsset?.tags.join(', ') ?? '',
      notes: initialAsset?.notes ?? '',
    },
  })

  async function handleValidSubmit(values: AssetFormInput) {
    await onSubmit(toAssetPayload(values))
  }

  return (
    <form
      className="space-y-5"
      noValidate
      onSubmit={(event) => void handleSubmit(handleValidSubmit)(event)}
    >
      {errorMessage ? (
        <div
          className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700"
          role="alert"
        >
          {errorMessage}
        </div>
      ) : null}

      <div className="grid gap-5 sm:grid-cols-2">
        <div className="space-y-1.5">
          <label
            className="block text-sm font-medium text-slate-800"
            htmlFor="asset-name"
          >
            Nama Website / Aplikasi
          </label>
          <Input
            id="asset-name"
            placeholder="mis. Portal Akademik"
            aria-invalid={Boolean(errors.name)}
            {...register('name')}
          />
          {errors.name ? (
            <p className="text-xs text-rose-600">{errors.name.message}</p>
          ) : null}
        </div>

        <div className="space-y-1.5">
          <label
            className="block text-sm font-medium text-slate-800"
            htmlFor="asset-url"
          >
            URL Website
          </label>
          <Input
            id="asset-url"
            type="url"
            placeholder="https://contoh.kampus.ac.id"
            aria-invalid={Boolean(errors.base_url)}
            {...register('base_url')}
          />
          {errors.base_url ? (
            <p className="text-xs text-rose-600">{errors.base_url.message}</p>
          ) : initialAsset ? (
            <p className="text-xs text-amber-700">
              Mengubah URL atau environment akan mereset status verifikasi
              domain.
            </p>
          ) : null}
        </div>
      </div>

      <div className="grid gap-5 sm:grid-cols-2 lg:grid-cols-4">
        <div className="space-y-1.5">
          <label
            className="block text-sm font-medium text-slate-800"
            htmlFor="asset-environment"
          >
            Environment
          </label>
          <select
            id="asset-environment"
            className={selectClassName}
            {...register('environment')}
          >
            {ENVIRONMENT_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <div className="space-y-1.5">
          <label
            className="block text-sm font-medium text-slate-800"
            htmlFor="asset-stack"
          >
            Stack Aplikasi
          </label>
          <select
            id="asset-stack"
            className={selectClassName}
            {...register('app_stack')}
          >
            {APP_STACK_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <div className="space-y-1.5">
          <label
            className="block text-sm font-medium text-slate-800"
            htmlFor="asset-proxy"
          >
            Proxy / Gateway
          </label>
          <select
            id="asset-proxy"
            className={selectClassName}
            {...register('proxy_type')}
          >
            {PROXY_TYPE_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <div className="space-y-1.5">
          <label
            className="block text-sm font-medium text-slate-800"
            htmlFor="asset-criticality"
          >
            Tingkat Kepentingan
          </label>
          <select
            id="asset-criticality"
            className={selectClassName}
            {...register('criticality')}
          >
            {CRITICALITY_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="space-y-1.5">
        <label
          className="block text-sm font-medium text-slate-800"
          htmlFor="asset-tags"
        >
          Tag (pisahkan dengan koma)
        </label>
        <Input
          id="asset-tags"
          placeholder="mis. akademik, publik, prioritas"
          {...register('tagsText')}
        />
        {errors.tagsText ? (
          <p className="text-xs text-rose-600">{errors.tagsText.message}</p>
        ) : null}
      </div>

      <div className="space-y-1.5">
        <label
          className="block text-sm font-medium text-slate-800"
          htmlFor="asset-notes"
        >
          Catatan (opsional)
        </label>
        <textarea
          id="asset-notes"
          rows={3}
          placeholder="Info singkat pengelola atau arsitektur aplikasi..."
          className="flex w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-950 shadow-sm outline-none placeholder:text-slate-400 focus-visible:border-indigo-500 focus-visible:ring-2 focus-visible:ring-indigo-500/20"
          {...register('notes')}
        />
        {errors.notes ? (
          <p className="text-xs text-rose-600">{errors.notes.message}</p>
        ) : null}
      </div>

      <div className="flex items-center justify-end gap-3 pt-2">
        <Button
          type="button"
          variant="outline"
          disabled={isSubmitting}
          onClick={onCancel}
        >
          Batal
        </Button>
        <Button type="submit" disabled={isSubmitting}>
          {isSubmitting ? 'Menyimpan...' : submitLabel}
        </Button>
      </div>
    </form>
  )
}
