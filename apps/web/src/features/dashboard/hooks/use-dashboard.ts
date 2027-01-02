import { useQuery } from '@tanstack/react-query'
import { getDashboardSummary } from '@/features/dashboard/api/dashboard-api'

export const dashboardKeys = {
  all: ['dashboard'] as const,
  summary: (params: { page: number; per_page: number }) =>
    [...dashboardKeys.all, 'summary', params] as const,
}

export function useDashboardSummary(page = 1, perPage = 20) {
  return useQuery({
    queryKey: dashboardKeys.summary({ page, per_page: perPage }),
    queryFn: () => getDashboardSummary({ page, per_page: perPage }),
  })
}
