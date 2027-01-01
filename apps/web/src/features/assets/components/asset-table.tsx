import { Link } from '@tanstack/react-router'
import { flexRender } from '@tanstack/react-table/flex-render'
import {
  getCoreRowModel,
  useLegacyTable,
  type LegacyColumnDef,
} from '@tanstack/react-table/legacy'
import { Eye, Pencil, Trash2 } from 'lucide-react'
import { useMemo } from 'react'
import { Button } from '@/components/ui/button'
import {
  HealthScoreBadge,
  VerificationBadge,
} from '@/features/assets/components/asset-badges'
import {
  APP_STACK_OPTIONS,
  ENVIRONMENT_OPTIONS,
  PROXY_TYPE_OPTIONS,
  getOptionLabel,
  type Asset,
} from '@/features/assets/schemas/asset.schema'

interface AssetTableProps {
  readonly items: Asset[]
  readonly isDeleting?: boolean
  readonly onDelete: (asset: Asset) => void
}

export function AssetTable({
  items,
  isDeleting = false,
  onDelete,
}: AssetTableProps) {
  const columns = useMemo<LegacyColumnDef<Asset>[]>(
    () => [
      {
        id: 'name',
        header: 'Website',
        cell: ({ row }) => {
          const asset = row.original
          return (
            <div>
              <Link
                className="font-medium text-slate-950 hover:text-indigo-600"
                to="/assets/$assetId"
                params={{ assetId: asset.id }}
              >
                {asset.name}
              </Link>
              <p className="text-xs text-slate-500">{asset.hostname}</p>
            </div>
          )
        },
      },
      {
        id: 'environment',
        header: 'Environment',
        cell: ({ row }) => (
          <span className="text-sm text-slate-700">
            {getOptionLabel(ENVIRONMENT_OPTIONS, row.original.environment)}
          </span>
        ),
      },
      {
        id: 'stack',
        header: 'Stack & Proxy',
        cell: ({ row }) => {
          const asset = row.original
          return (
            <div>
              <p className="text-sm text-slate-800">
                {getOptionLabel(APP_STACK_OPTIONS, asset.app_stack)}
              </p>
              <p className="text-xs text-slate-500">
                {getOptionLabel(PROXY_TYPE_OPTIONS, asset.proxy_type)}
              </p>
            </div>
          )
        },
      },
      {
        id: 'verification_status',
        header: 'Status Verifikasi',
        cell: ({ row }) => (
          <VerificationBadge status={row.original.verification_status} />
        ),
      },
      {
        id: 'health_score',
        header: 'Skor',
        cell: ({ row }) => (
          <HealthScoreBadge score={row.original.health_score} />
        ),
      },
      {
        id: 'actions',
        header: 'Aksi',
        cell: ({ row }) => {
          const asset = row.original
          return (
            <div className="flex items-center justify-end gap-1">
              <Button asChild variant="ghost" size="sm">
                <Link
                  to="/assets/$assetId"
                  params={{ assetId: asset.id }}
                  aria-label={`Detail ${asset.name}`}
                >
                  <Eye className="size-4" aria-hidden />
                </Link>
              </Button>
              <Button asChild variant="ghost" size="sm">
                <Link
                  to="/assets/$assetId/edit"
                  params={{ assetId: asset.id }}
                  aria-label={`Edit ${asset.name}`}
                >
                  <Pencil className="size-4" aria-hidden />
                </Link>
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={isDeleting}
                aria-label={`Hapus ${asset.name}`}
                onClick={() => onDelete(asset)}
              >
                <Trash2 className="size-4 text-rose-600" aria-hidden />
              </Button>
            </div>
          )
        },
      },
    ],
    [isDeleting, onDelete],
  )

  const table = useLegacyTable({
    data: items,
    columns,
    getCoreRowModel: getCoreRowModel(),
  })

  if (items.length === 0) {
    return (
      <div className="rounded-xl border border-dashed border-slate-300 bg-white px-6 py-12 text-center">
        <p className="text-sm font-medium text-slate-900">
          Belum ada website yang terdaftar.
        </p>
        <p className="mt-1 text-sm text-slate-500">
          Tambahkan website kantor atau lab lokal untuk mulai mengelola audit
          keamanan.
        </p>
      </div>
    )
  }

  return (
    <div className="overflow-x-auto rounded-2xl border border-slate-200 bg-white shadow-sm">
      <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
        <thead className="bg-slate-50">
          {table.getHeaderGroups().map((headerGroup) => (
            <tr key={headerGroup.id}>
              {headerGroup.headers.map((header) => (
                <th
                  key={header.id}
                  scope="col"
                  className="px-4 py-3 text-xs font-semibold tracking-wide text-slate-600 uppercase"
                >
                  {header.isPlaceholder
                    ? null
                    : flexRender(
                        header.column.columnDef.header,
                        header.getContext(),
                      )}
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody className="divide-y divide-slate-100 bg-white">
          {table.getRowModel().rows.map((row) => (
            <tr key={row.id} className="hover:bg-slate-50/70">
              {row.getVisibleCells().map((cell) => (
                <td key={cell.id} className="px-4 py-3.5 align-middle">
                  {flexRender(cell.column.columnDef.cell, cell.getContext())}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
