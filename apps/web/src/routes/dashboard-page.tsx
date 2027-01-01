import { useNavigate } from '@tanstack/react-router'
import { Boxes, KeyRound, Route, TestTube2 } from 'lucide-react'
import { AppShell } from '@/components/layout/app-shell'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import { useAuth } from '@/features/auth'

const capabilities = [
    {
        icon: Route,
        title: 'Type-safe routing',
        description:
            'TanStack Router with protected routes and explicit not-found handling.',
    },
    {
        icon: KeyRound,
        title: 'Rotating authentication',
        description:
            'Memory-only access JWT with persistent rotating refresh sessions.',
    },
    {
        icon: Boxes,
        title: 'Feature-oriented',
        description:
            'Clear boundaries between routes, business features, UI, and integrations.',
    },
    {
        icon: TestTube2,
        title: 'Ready to test',
        description:
            'Vitest, Testing Library, MSW, and Playwright foundations included.',
    },
]

export function DashboardPage() {
    const navigate = useNavigate()
    const { user } = useAuth()

    return (
        <AppShell onLogout={() => void navigate({ to: '/login', replace: true })}>
            <section aria-labelledby="dashboard-heading">
                <p className="text-sm font-medium text-indigo-600">Dashboard</p>
                <h1
                    className="mt-2 text-3xl font-bold tracking-tight text-slate-950"
                    id="dashboard-heading"
                >
                    Hello, {user?.name ?? 'there'}.
                </h1>
                <p className="mt-3 max-w-2xl text-slate-600">
                    The starter foundation is running. Add business features without
                    mixing API, state, and presentation concerns.
                </p>

                <div className="mt-8 grid gap-4 sm:grid-cols-2">
                    {capabilities.map(({ icon: Icon, title, description }) => (
                        <Card key={title}>
                            <CardHeader className="flex-row items-center gap-3 space-y-0">
                                <span className="grid size-10 shrink-0 place-items-center rounded-xl bg-indigo-50 text-indigo-600">
                                    <Icon className="size-5" aria-hidden />
                                </span>
                                <h2 className="font-semibold text-slate-950">{title}</h2>
                            </CardHeader>
                            <CardContent>
                                <p className="text-sm leading-6 text-slate-600">
                                    {description}
                                </p>
                            </CardContent>
                        </Card>
                    ))}
                </div>
            </section>
        </AppShell>
    )
}
