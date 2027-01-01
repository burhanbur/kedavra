import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import {
  checkVerification,
  createVerificationChallenge,
  listVerifications,
} from '@/features/assets/api/verifications-api'
import type { VerificationMethod } from '@/features/assets/schemas/verification.schema'

export function useVerifications(assetId: string) {
  return useQuery({
    queryKey: ['verifications', assetId],
    queryFn: () => listVerifications(assetId),
    enabled: assetId.length > 0,
  })
}

export function useCreateVerificationChallenge(assetId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (method: VerificationMethod) =>
      createVerificationChallenge(assetId, method),
    onSuccess: async () => {
      toast.success('Kode verifikasi siap dipasang.')
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['verifications', assetId] }),
        queryClient.invalidateQueries({ queryKey: ['asset', assetId] }),
        queryClient.invalidateQueries({ queryKey: ['assets'] }),
      ])
    },
    onError: (err: Error) => {
      toast.error(err.message || 'Gagal membuat kode verifikasi.')
    },
  })
}

export function useCheckVerification(assetId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (verificationId: string) =>
      checkVerification(assetId, verificationId),
    onSuccess: async (result) => {
      if (result.status === 'verified') {
        toast.success('Kepemilikan domain berhasil diverifikasi!')
      } else {
        toast.error(result.last_error ?? 'Verifikasi belum berhasil.')
      }
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['verifications', assetId] }),
        queryClient.invalidateQueries({ queryKey: ['asset', assetId] }),
        queryClient.invalidateQueries({ queryKey: ['assets'] }),
      ])
    },
    onError: (err: Error) => {
      toast.error(err.message || 'Gagal menjalankan pengecekan verifikasi.')
    },
  })
}
