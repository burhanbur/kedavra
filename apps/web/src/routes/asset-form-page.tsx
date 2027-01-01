import { Link, useNavigate, useParams } from '@tanstack/react-router'
import { ArrowLeft } from 'lucide-react'
import { AppShell } from '@/components/layout/app-shell'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import {
  AssetForm,
  useAsset,
  useCreateAsset,
  useUpdateAsset,
  type AssetPayload,
} from '@/features/assets'

export function AssetCreatePage() {
  const navigate = useNavigate()
  const createMutation = useCreateAsset()

  async function handleCreate(payload: AssetPayload) {
    const created = await createMutation.mutateAsync(payload)
    await navigate({ to: '/assets/$assetId', params: { assetId: created.id } })
  }

  return (
    <AppShell onLogout={() => void navigate({ to: '/login', replace: true })}>
      <div className="space-y-6">
        <Link
          className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-600 hover:text-indigo-600"
          to="/assets"
        >
          <ArrowLeft className="size-4" aria-hidden />
          Kembali ke Daftar Website
        </Link>
        <Card>
          <CardHeader>
            <h1 className="text-xl font-bold text-slate-950">
              Tambah Website Baru
            </h1>
            <p className="text-sm text-slate-600">
              Daftarkan aplikasi web kantor atau lab. Status awal adalah{' '}
              <strong>Belum Diverifikasi</strong> sebelum Anda memverifikasi
              kepemilikan domain.
            </p>
          </CardHeader>
          <CardContent>
            <AssetForm
              submitLabel="Simpan Website"
              isSubmitting={createMutation.isPending}
              errorMessage={createMutation.error?.message ?? null}
              onSubmit={handleCreate}
              onCancel={() => void navigate({ to: '/assets' })}
            />
          </CardContent>
        </Card>
      </div>
    </AppShell>
  )
}

export function AssetEditPage() {
  const navigate = useNavigate()
  const { assetId = '' } = useParams({ strict: false })
  const query = useAsset(assetId)
  const updateMutation = useUpdateAsset(assetId)

  async function handleUpdate(payload: AssetPayload) {
    await updateMutation.mutateAsync(payload)
    await navigate({ to: '/assets/$assetId', params: { assetId } })
  }

  return (
    <AppShell onLogout={() => void navigate({ to: '/login', replace: true })}>
      <div className="space-y-6">
        <Link
          className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-600 hover:text-indigo-600"
          to="/assets/$assetId"
          params={{ assetId }}
        >
          <ArrowLeft className="size-4" aria-hidden />
          Kembali ke Detail Website
        </Link>
        <Card>
          <CardHeader>
            <h1 className="text-xl font-bold text-slate-950">Edit Website</h1>
          </CardHeader>
          <CardContent>
            {query.isLoading ? (
              <p className="text-sm text-slate-500">Memuat data website...</p>
            ) : query.isError || !query.data ? (
              <p className="text-sm text-rose-600" role="alert">
                Gagal memuat detail website.
              </p>
            ) : (
              <AssetForm
                initialAsset={query.data}
                submitLabel="Simpan Perubahan"
                isSubmitting={updateMutation.isPending}
                errorMessage={updateMutation.error?.message ?? null}
                onSubmit={handleUpdate}
                onCancel={() =>
                  void navigate({
                    to: '/assets/$assetId',
                    params: { assetId },
                  })
                }
              />
            )}
          </CardContent>
        </Card>
      </div>
    </AppShell>
  )
}
