import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, Cpu } from 'lucide-react'
import { z } from 'zod'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import { apiClient } from '@/lib/api-client'

const technologySchema = z.object({
  id: z.string(),
  asset_id: z.string(),
  name: z.string(),
  version: z.string(),
  category: z.string(),
  confidence: z.string(),
  is_eol: z.boolean(),
  eol_reason: z.string().optional(),
  first_seen_at: z.string(),
  last_seen_at: z.string(),
})

const technologiesEnvelopeSchema = z.object({
  data: z.array(technologySchema),
})

export type AssetTechnology = z.infer<typeof technologySchema>

async function listAssetTechnologies(
  assetId: string,
): Promise<AssetTechnology[]> {
  const response = await apiClient.get(
    `/assets/${encodeURIComponent(assetId)}/technologies`,
  )
  return technologiesEnvelopeSchema.parse(response.data).data
}

export function AssetTechnologiesCard({ assetId }: { assetId: string }) {
  const query = useQuery({
    queryKey: ['asset-technologies', assetId],
    queryFn: () => listAssetTechnologies(assetId),
    enabled: Boolean(assetId),
  })

  const items = query.data ?? []

  return (
    <Card>
      <CardHeader className="flex flex-row items-center gap-2">
        <Cpu className="size-4 text-indigo-600" aria-hidden />
        <div>
          <h2 className="text-base font-semibold text-slate-950">
            Inventaris Teknologi ({items.length})
          </h2>
          <p className="text-xs text-slate-500">
            Terdeteksi secara pasif dari signature header & HTML aman.
          </p>
        </div>
      </CardHeader>
      <CardContent>
        {query.isLoading ? (
          <p className="text-sm text-slate-500">Memuat inventaris...</p>
        ) : items.length === 0 ? (
          <p className="text-sm text-slate-500">
            Belum ada teknologi terdeteksi. Jalankan scan keamanan untuk
            memetakan stack website.
          </p>
        ) : (
          <div className="divide-y divide-slate-100">
            {items.map((tech) => (
              <div
                key={tech.id}
                className="flex flex-col gap-1 py-2.5 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-slate-900">
                      {tech.name}
                      {tech.version ? ` ${tech.version}` : ''}
                    </span>
                    <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] uppercase text-slate-600">
                      {tech.category}
                    </span>
                    {tech.is_eol ? (
                      <span className="inline-flex items-center gap-1 rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-[11px] font-medium text-amber-800">
                        <AlertTriangle className="size-3" aria-hidden />
                        EOL / Usang
                      </span>
                    ) : null}
                  </div>
                  {tech.eol_reason ? (
                    <p className="text-xs text-amber-800">{tech.eol_reason}</p>
                  ) : null}
                </div>
                <span className="text-[11px] text-slate-500">
                  Terakhir terlihat:{' '}
                  {new Date(tech.last_seen_at).toLocaleDateString('id-ID')}
                </span>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
