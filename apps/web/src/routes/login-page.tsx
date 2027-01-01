import { useNavigate } from '@tanstack/react-router'
import { ShieldCheck } from 'lucide-react'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import { LoginForm } from '@/features/auth'

export function LoginPage() {
    const navigate = useNavigate()

    return (
        <main className="grid min-h-screen place-items-center bg-slate-50 px-4 py-12">
            <div className="w-full max-w-md">
                <div className="mb-8 text-center">
                    <span className="mx-auto mb-4 grid size-12 place-items-center rounded-2xl bg-indigo-600 text-white shadow-lg shadow-indigo-600/20">
                        <ShieldCheck className="size-6" aria-hidden />
                    </span>
                    <h1 className="text-3xl font-bold tracking-tight text-slate-950">
                        Welcome back
                    </h1>
                    <p className="mt-2 text-sm text-slate-600">
                        Sign in with your account to continue.
                    </p>
                </div>
                <Card>
                    <CardHeader>
                        <h2 className="text-lg font-semibold text-slate-950">Sign in</h2>
                        <p className="text-sm text-slate-500">
                            Use your username or email address.
                        </p>
                    </CardHeader>
                    <CardContent>
                        <LoginForm
                            onSuccess={() =>
                                void navigate({ to: '/dashboard', replace: true })
                            }
                        />
                    </CardContent>
                </Card>
            </div>
        </main>
    )
}
