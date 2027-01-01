import { apiClient } from '@/lib/api-client'
import {
  verificationChallengeEnvelopeSchema,
  verificationEnvelopeSchema,
  verificationListEnvelopeSchema,
  type VerificationChallenge,
  type VerificationMethod,
  type VerificationRecord,
} from '@/features/assets/schemas/verification.schema'

export async function listVerifications(
  assetId: string,
): Promise<VerificationRecord[]> {
  const response = await apiClient.get(
    `/assets/${encodeURIComponent(assetId)}/verifications`,
  )
  return verificationListEnvelopeSchema.parse(response.data).data
}

export async function createVerificationChallenge(
  assetId: string,
  method: VerificationMethod,
): Promise<VerificationChallenge> {
  const response = await apiClient.post(
    `/assets/${encodeURIComponent(assetId)}/verifications`,
    { method },
  )
  return verificationChallengeEnvelopeSchema.parse(response.data).data
}

export async function checkVerification(
  assetId: string,
  verificationId: string,
): Promise<VerificationRecord> {
  const response = await apiClient.post(
    `/assets/${encodeURIComponent(assetId)}/verifications/${encodeURIComponent(verificationId)}/check`,
  )
  return verificationEnvelopeSchema.parse(response.data).data
}
