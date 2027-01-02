import { Link } from '@tanstack/react-router'
import { LogOut, ShieldCheck } from 'lucide-react'
import type { ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { env } from '@/config/env'
import { useAuth } from '@/features/auth'

interface AppShellProps {
  readonly children: ReactNode
  readonly onLogout: () => void
}

export function AppShell({ children, onLogout }: AppShellProps) {
  const { user, logout } = useAuth()

  async function handleLogout() {
    await logout()
    onLogout()
  }

  return (
    <div className="min-h-screen bg-slate-50">
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 py-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <span className="grid size-10 place-items-center rounded-xl bg-indigo-600 text-white">
              <ShieldCheck className="size-5" aria-hidden />
            </span>
            <div>
              <p className="font-semibold text-slate-950">{env.appName}</p>
              <p className="text-xs text-slate-500">
                Security Audit &amp; Anti-Judol Platform
              </p>
            </div>
          </div>
          <nav
            className="flex flex-wrap items-center gap-4 text-sm font-medium"
            aria-label="Navigasi utama"
          >
            <Link
              className="text-slate-600 hover:text-indigo-600 [&.active]:text-indigo-600"
              to="/dashboard"
            >
              Dashboard
            </Link>
            <Link
              className="text-slate-600 hover:text-indigo-600 [&.active]:text-indigo-600"
              to="/assets"
            >
              Website
            </Link>
            <Link
              className="text-slate-600 hover:text-indigo-600 [&.active]:text-indigo-600"
              to="/findings"
            >
              Temuan
            </Link>
            <Link
              className="text-slate-600 hover:text-indigo-600 [&.active]:text-indigo-600"
              to="/rules/keywords"
            >
              Kamus Judol
            </Link>
            <Link
              className="text-slate-600 hover:text-indigo-600 [&.active]:text-indigo-600"
              to="/notifications"
            >
              Notifikasi
            </Link>
          </nav>
          <div className="flex items-center gap-3">
            <div className="hidden text-right sm:block">
              <p className="text-sm font-medium text-slate-900">{user?.name}</p>
              <p className="text-xs text-slate-500">{user?.email}</p>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void handleLogout()}
            >
              <LogOut className="mr-1.5 size-4" aria-hidden />
              Keluar
            </Button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-8 sm:px-6 lg:px-8">
        {children}
      </main>
    </div>
  )
}
