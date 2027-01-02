import { apiClient } from '@/lib/api-client'
import {
  greyboxProfileEnvelopeSchema,
  greyboxProfileListEnvelopeSchema,
  type GreyboxAuthType,
  type GreyboxProfile,
} from '@/features/greybox/schemas/greybox.schema'

export interface CreateGreyboxProfilePayload {
  name: string
  auth_type: GreyboxAuthType
  secret: string
  role_label: string
  expires_at: string
}

export async function listGreyboxProfiles(
  assetId: string,
): Promise<GreyboxProfile[]> {
  const response = await apiClient.get(
    `/assets/${encodeURIComponent(assetId)}/greybox-profiles`,
  )
  return greyboxProfileListEnvelopeSchema.parse(response.data).data
}

export async function createGreyboxProfile(
  assetId: string,
  payload: CreateGreyboxProfilePayload,
): Promise<GreyboxProfile> {
  const response = await apiClient.post(
    `/assets/${encodeURIComponent(assetId)}/greybox-profiles`,
    payload,
  )
  return greyboxProfileEnvelopeSchema.parse(response.data).data
}

export async function toggleGreyboxProfile(
  assetId: string,
  profileId: string,
  isActive: boolean,
): Promise<GreyboxProfile> {
  const response = await apiClient.patch(
    `/assets/${encodeURIComponent(assetId)}/greybox-profiles/${encodeURIComponent(profileId)}`,
    { is_active: isActive },
  )
  return greyboxProfileEnvelopeSchema.parse(response.data).data
}

export async function deleteGreyboxProfile(
  assetId: string,
  profileId: string,
): Promise<void> {
  await apiClient.delete(
    `/assets/${encodeURIComponent(assetId)}/greybox-profiles/${encodeURIComponent(profileId)}`,
  )
}
