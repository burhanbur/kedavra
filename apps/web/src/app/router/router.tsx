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

const dashboardRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/dashboard',
  beforeLoad: () => {
    if (authSession.getSnapshot().status !== 'authenticated') {
      return redirect({ to: '/login' })
    }
  },
  component: DashboardPage,
})

function requireAuth() {
  if (authSession.getSnapshot().status !== 'authenticated') {
    return redirect({ to: '/login' })
  }
}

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

const routeTree = rootRoute.addChildren([
  indexRoute,
  loginRoute,
  dashboardRoute,
  assetsRoute,
  assetCreateRoute,
  assetDetailRoute,
  assetEditRoute,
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
