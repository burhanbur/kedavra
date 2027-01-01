import type { InputHTMLAttributes } from 'react'
import { cn } from '@/lib/utils'

type InputProps = Readonly<InputHTMLAttributes<HTMLInputElement>>

export function Input({ className, ...props }: InputProps) {
    return (
        <input
            className={cn(
                'flex h-10 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-950 shadow-sm outline-none placeholder:text-slate-400 focus-visible:border-indigo-500 focus-visible:ring-2 focus-visible:ring-indigo-500/20 disabled:cursor-not-allowed disabled:opacity-50',
                className,
            )}
            {...props}
        />
    )
}
