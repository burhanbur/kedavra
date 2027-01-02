import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  createGreyboxProfile,
  deleteGreyboxProfile,
  listGreyboxProfiles,
  toggleGreyboxProfile,
  type CreateGreyboxProfilePayload,
} from '@/features/greybox/api/greybox-api'

export function greyboxQueryKey(assetId: string) {
  return ['greybox-profiles', 'asset', assetId] as const
}

export function useGreyboxProfiles(assetId: string) {
  return useQuery({
    queryKey: greyboxQueryKey(assetId),
    queryFn: () => listGreyboxProfiles(assetId),
    enabled: Boolean(assetId),
  })
}

export function useCreateGreyboxProfile(assetId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (payload: CreateGreyboxProfilePayload) =>
      createGreyboxProfile(assetId, payload),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: greyboxQueryKey(assetId) })
    },
  })
}

export function useToggleGreyboxProfile(assetId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (input: { profileId: string; isActive: boolean }) =>
      toggleGreyboxProfile(assetId, input.profileId, input.isActive),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: greyboxQueryKey(assetId) })
    },
  })
}

export function useDeleteGreyboxProfile(assetId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (profileId: string) =>
      deleteGreyboxProfile(assetId, profileId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: greyboxQueryKey(assetId) })
    },
  })
}
