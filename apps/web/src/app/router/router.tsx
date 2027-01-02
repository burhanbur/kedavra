import {
  createRootRoute,
  createRoute,
  createRouter,
  redirect,
} from '@tanstack/react-router'
import { RootLayout } from '@/app/router/root-layout'
import { authSession } from '@/features/auth'
import { AssetDetailPage } from '@/routes/asset-detail-page'
import { AssetCreatePage, AssetEditPage } from '@/routes/asset-form-page'
import { AssetsPage } from '@/routes/assets-page'
import { DashboardPage } from '@/routes/dashboard-page'
import { FindingDetailPage } from '@/routes/finding-detail-page'
import { FindingsPage } from '@/routes/findings-page'
import { KeywordRulesPage } from '@/routes/keyword-rules-page'
import { NotificationsPage } from '@/routes/notifications-page'
import { LoginPage } from '@/routes/login-page'
import { NotFoundPage } from '@/routes/not-found-page'
import { RouteErrorPage } from '@/routes/route-error-page'

const rootRoute = createRootRoute({
  component: RootLayout,
  notFoundComponent: NotFoundPage,
  errorComponent: ({ error, reset }) => (
    <RouteErrorPage error={error} reset={reset} />
  ),
})

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/',
  beforeLoad: () => {
    const destination =
      authSession.getSnapshot().status === 'authenticated'
        ? '/dashboard'
        : '/login'
    return redirect({ to: destination })
  },
})

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/login',
  beforeLoad: () => {
    if (authSession.getSnapshot().status === 'authenticated') {
      return redirect({ to: '/dashboard' })
    }
  },
  component: LoginPage,
})

function requireAuth() {
  if (authSession.getSnapshot().status !== 'authenticated') {
    return redirect({ to: '/login' })
  }
}

const dashboardRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/dashboard',
  beforeLoad: requireAuth,
  component: DashboardPage,
})

const assetsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/assets',
  beforeLoad: requireAuth,
  component: AssetsPage,
})

const assetCreateRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/assets/new',
  beforeLoad: requireAuth,
  component: AssetCreatePage,
})

const assetDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/assets/$assetId',
  beforeLoad: requireAuth,
  component: AssetDetailPage,
})

const assetEditRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/assets/$assetId/edit',
  beforeLoad: requireAuth,
  component: AssetEditPage,
})

const findingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/findings',
  beforeLoad: requireAuth,
  component: FindingsPage,
})

const findingDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/findings/$findingId',
  beforeLoad: requireAuth,
  component: FindingDetailPage,
})

const keywordRulesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/rules/keywords',
  beforeLoad: requireAuth,
  component: KeywordRulesPage,
})

const notificationsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/notifications',
  beforeLoad: requireAuth,
  component: NotificationsPage,
})

const routeTree = rootRoute.addChildren([
  indexRoute,
  loginRoute,
  dashboardRoute,
  assetsRoute,
  assetCreateRoute,
  assetDetailRoute,
  assetEditRoute,
  findingsRoute,
  findingDetailRoute,
  keywordRulesRoute,
  notificationsRoute,
])

export const router = createRouter({
  routeTree,
  defaultPreload: 'intent',
  scrollRestoration: true,
})

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
