import {
    createRootRoute,
    createRoute,
    createRouter,
    redirect,
} from '@tanstack/react-router'
import { RootLayout } from '@/app/router/root-layout'
import { authSession } from '@/features/auth'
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

const routeTree = rootRoute.addChildren([
    indexRoute,
    loginRoute,
    dashboardRoute,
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
