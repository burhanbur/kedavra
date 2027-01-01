import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import {
  createAsset,
  deleteAsset,
  getAsset,
  listAssets,
  updateAsset,
  type ListAssetsParams,
} from '@/features/assets/api/assets-api'
import type { AssetPayload } from '@/features/assets/schemas/asset.schema'

export const assetKeys = {
  all: ['assets'] as const,
  lists: () => [...assetKeys.all, 'list'] as const,
  list: (params: ListAssetsParams) => [...assetKeys.lists(), params] as const,
  details: () => [...assetKeys.all, 'detail'] as const,
  detail: (id: string) => [...assetKeys.details(), id] as const,
}

export function useAssets(params: ListAssetsParams) {
  return useQuery({
    queryKey: assetKeys.list(params),
    queryFn: () => listAssets(params),
  })
}

export function useAsset(id: string) {
  return useQuery({
    queryKey: assetKeys.detail(id),
    queryFn: () => getAsset(id),
    enabled: id.length > 0,
  })
}

export function useCreateAsset() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: AssetPayload) => createAsset(payload),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: assetKeys.lists() })
      toast.success('Website berhasil ditambahkan.')
    },
    onError: (err: Error) => {
      toast.error(err.message || 'Gagal menambahkan website.')
    },
  })
}

export function useUpdateAsset(id: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: Partial<AssetPayload>) => updateAsset(id, payload),
    onSuccess: async (updated) => {
      queryClient.setQueryData(assetKeys.detail(id), updated)
      await queryClient.invalidateQueries({ queryKey: assetKeys.lists() })
      toast.success('Data website berhasil diperbarui.')
    },
    onError: (err: Error) => {
      toast.error(err.message || 'Gagal memperbarui website.')
    },
  })
}

export function useDeleteAsset() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => deleteAsset(id),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: assetKeys.lists() })
      toast.success('Website berhasil dihapus.')
    },
    onError: (err: Error) => {
      toast.error(err.message || 'Gagal menghapus website.')
    },
  })
}
